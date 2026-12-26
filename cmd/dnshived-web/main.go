// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// dnshived-web is the operator web UI for a dnshived cluster.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"dnshived/internal/cliguard"
	"dnshived/internal/instlock"
	"dnshived/internal/labprofile"
	"dnshived/internal/loglevel"
	"dnshived/internal/memlimit"
	"dnshived/internal/passpolicy"
	"dnshived/internal/tlspin"
	"dnshived/internal/webauth"
)

var version = "0.9.7-dev"

// webMemoryShare is the percentage of the host's RAM the web interface's soft memory limit is set to.
const webMemoryShare = 15

func main() {
	cfgPath := flag.String("config", "/etc/dnshived/web.json", "dnshived-web config path")
	showVersion := flag.Bool("version", false, "print version and exit")
	hashPassword := flag.String("hash-password", "", "print a PBKDF2 hash for the given password and exit (for building webui-users.json without hand-rolling the hash format)")
	resetUser := flag.String("reset-user", "", "add this user, or reset their password if they already exist, and exit — the console-based recovery path for a lost web-UI password")
	resetRole := flag.String("role", "admin", "role for -reset-user (admin, scopeadmin or readonly)")
	resetEmail := flag.String("email", "", "email address for -reset-user (kept unchanged when empty)")
	resetPassword := flag.String("password", "", "new password for -reset-user (prompted interactively, without echo, if omitted)")
	usersFileFlag := flag.String("users-file", "", "webui-users.json path for -reset-user (default: read from -config's users_file)")
	cliguard.Parse("dnshived-web", false)

	if *showVersion {
		fmt.Println("dnshived-web", version)
		os.Exit(0)
	}

	role := cliguard.Daemon
	if *resetUser != "" {
		role = cliguard.RootTool
	}
	cliguard.CheckUser("dnshived-web", role, "dnshived")
	if role == cliguard.Daemon {
		if err := instlock.Hold("/run/dnshived/web.lock"); err != nil {
			cliguard.Exit("dnshived-web", err)
		}
		loglevel.Capture(os.Stderr)
	}

	if *hashPassword != "" {
		rating := passpolicy.Rate(*hashPassword, passpolicy.Context{})
		log.Printf("password strength: %s", rating.TextBar())
		if len(rating.Problems) > 0 {
			log.Fatalf("password refused: it %s", rating.ProblemText())
		}
		hash, err := webauth.HashPassword(*hashPassword)
		if err != nil {
			log.Fatalf("hash password: %v", err)
		}
		fmt.Println(hash)
		os.Exit(0)
	}

	if *resetUser != "" {
		runResetUser(*cfgPath, *usersFileFlag, *resetUser, *resetRole, *resetPassword, *resetEmail)
		os.Exit(0)
	}

	if msg, err := memlimit.Apply(webMemoryShare); err != nil {
		log.Printf("[INIT] memory: %s: %v", msg, err)
	} else {
		log.Printf("[INIT] memory: %s", msg)
	}

	cfg, err := loadWebConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	store, err := webauth.Load(cfg.UsersFile)
	if err != nil {
		log.Fatalf("users file: %v", err)
	}
	log.Printf("[INIT] loaded %d web-UI user(s) from %s", len(store.Users), cfg.UsersFile)
	go webauth.PrepareTiming()

	templates, err := LoadTemplates(cfg.TemplatesFile)
	if err != nil {
		log.Fatalf("templates file: %v", err)
	}
	log.Printf("[INIT] loaded %d template(s) from %s", len(templates.Templates), cfg.TemplatesFile)

	log.Printf("[INIT] polling %d cluster node(s)", len(cfg.Nodes))

	ref := newConfigRef(cfg)
	useTemplateShare(templates, ref)
	tlspin.SetFile(cfg.TLSCert)

	repl := newAuthSync(store, ref)
	if created, err := store.EnsureSessionKey(repl.selfName()); err != nil {
		log.Fatalf("session key: %v", err)
	} else if created {
		if err := store.Save(cfg.UsersFile); err != nil {
			log.Fatalf("save session key: %v", err)
		}
	}
	loginWaitsForSync = repl.waitingForFirstSync
	repl.run()
	runNotifier(context.Background(), store, ref, repl.selfName)
	runDashboardLog(context.Background(), ref)
	probeDoc := newProbeHostsDoc(ref, *cfgPath, repl.selfName)
	probeSync := newProbeHostsSyncer(ref, probeDoc, repl.selfName)
	probeDoc.strict, probeDoc.push, probeDoc.sync = repl.strict, probeSync.PushAll, probeSync.SyncOnce
	probeHostsShared = probeDoc
	runProbeHostsSync(context.Background(), probeSync)
	probeDocHandlers := probeDoc.handlers(probeSync.PushAll)
	nodesDoc := newNodesDoc(ref, *cfgPath, repl.selfName)
	nodesSync := newListSyncer(ref, nodesDoc, repl.selfName)
	nodesDoc.strict, nodesDoc.push, nodesDoc.sync = repl.strict, nodesSync.PushAll, nodesSync.SyncOnce
	nodesShared = nodesDoc
	runNodesSync(context.Background(), nodesSync)
	go runTokenHandover(context.Background(), ref, *cfgPath)
	nodesDocHandlers := nodesDoc.handlers(nodesSync.PushAll)
	dnsDrafts = openDraftStore(filepath.Join(filepath.Dir(*cfgPath), "web-drafts.json"))
	if dnsDrafts.broken != nil {
		log.Printf("[DRAFTS] unstaged DNS edits are unavailable until the file is repaired: %v", dnsDrafts.broken)
	}
	runDraftsSync(context.Background(), ref)
	selfNameFn = repl.selfName
	newCatchUp(ref).run(context.Background())
	followLogLevel(context.Background(), ref)
	runNodesReconcile(context.Background(), ref, *cfgPath)

	labprofile.Start(func() string { return "/var/lib/dnshived" })
	startPendingSummaryTicker(ref)
	startVerifyCacheCleanup()
	watchUsersFile(store, cfg.UsersFile, func() {
		go func() {
			repl.settle()
			repl.pushAll()
		}()
	})
	go refreshSnapshotLoop(ref)
	go updates.run(ref)

	mux := http.NewServeMux()

	mux.HandleFunc("GET /login", handleLoginGet(store))
	mux.HandleFunc("POST /login", handleLoginPost(store, ref))
	idleTimeout = store.IdleTimeout
	mux.HandleFunc("POST /logout", handleLogout)
	mux.HandleFunc("GET /language", handleLanguage)
	mux.HandleFunc("POST /session/touch", authenticate(store, handleSessionTouch))
	mux.HandleFunc("GET /forgot", handleForgotGet(store, ref))
	mux.HandleFunc("POST /forgot", handleForgotPost(store, repl, ref))
	mux.HandleFunc("GET /reset", handleResetGet(store))
	mux.HandleFunc("POST /reset", handleResetPost(store, repl, ref))
	mux.HandleFunc("POST /password-strength", handlePasswordStrength(store))
	mux.HandleFunc("/favicon.ico", handleFavicon)
	mux.HandleFunc("/favicon.svg", handleFavicon)
	mux.HandleFunc("/", requirePermission(store, webauth.PermViewStatus, handleStatus(ref)))
	mux.HandleFunc("/status", requirePermission(store, webauth.PermViewStatus, handleStatus(ref)))
	mux.HandleFunc("/scopes", requirePermission(store, webauth.PermViewStatus, handleScopes(ref)))
	mux.HandleFunc("/scopes/{name}", requirePermission(store, webauth.PermViewStatus, handleScopeDetail(ref, templates)))
	mux.HandleFunc("GET /config/import", requirePermission(store, webauth.PermEditConfig, handleImportGet))
	mux.HandleFunc("POST /config/import/upload", requirePermission(store, webauth.PermEditConfig, handleImportUpload))
	mux.HandleFunc("POST /config/import/preview", requirePermission(store, webauth.PermEditConfig, handleImportPreview(ref)))
	mux.HandleFunc("POST /config/import/stage", requirePermission(store, webauth.PermEditConfig, handleImportStage(ref)))
	mux.HandleFunc("POST /scopes/parked/enable", requirePermission(store, webauth.PermEditScopes, handleParkedEnable(ref)))
	mux.HandleFunc("POST /scopes/parked/remove", requirePermission(store, webauth.PermEditScopes, handleParkedRemove(ref)))
	mux.HandleFunc("POST /scopes/{name}/reservations", requirePermission(store, webauth.PermEditScopes, promoteLeaseFormHandler(ref)))
	mux.HandleFunc("GET /shelf", requirePermission(store, webauth.PermViewStatus, handleShelfPage(ref)))
	mux.HandleFunc("GET /devices/names/search", requirePermission(store, webauth.PermEditScopes, handleNameSearch(ref)))
	mux.HandleFunc("POST /devices/names", requirePermission(store, webauth.PermEditScopes, handleDeviceNames(ref)))
	mux.HandleFunc("POST /shelf/action", requirePermission(store, webauth.PermEditScopes, handleShelfAction(ref)))
	mux.HandleFunc("GET /findings", requirePermission(store, webauth.PermViewStatus, handleFindingsPage(ref)))
	mux.HandleFunc("POST /findings/action", requirePermission(store, webauth.PermEditScopes, handleFindingsAction(ref)))
	mux.HandleFunc("GET /shelf/kept", requirePermission(store, webauth.PermViewStatus, handleShelfKeptPage(ref)))
	mux.HandleFunc("POST /shelf/restore", requirePermission(store, webauth.PermEditScopes, handleShelfRestore(ref)))
	mux.HandleFunc("POST /shelf/stage", requirePermission(store, webauth.PermEditScopes, handleShelfStage(ref)))
	mux.HandleFunc("GET /reservations/import", requirePermission(store, webauth.PermEditScopes, handleResImportForm(ref)))
	mux.HandleFunc("POST /reservations/import", requirePermission(store, webauth.PermEditScopes, handleResImportPost(ref)))
	mux.HandleFunc("GET /scopes/{name}/import", requirePermission(store, webauth.PermEditScopes, handleResImportForm(ref)))
	mux.HandleFunc("POST /scopes/{name}/import", requirePermission(store, webauth.PermEditScopes, handleResImportPost(ref)))
	mux.HandleFunc("POST /reservations/import/stage", requirePermission(store, webauth.PermEditScopes, handleResImportStage(ref)))
	mux.HandleFunc("POST /scopes/{name}/import/stage", requirePermission(store, webauth.PermEditScopes, handleResImportStage(ref)))
	mux.HandleFunc("GET /scopes/{name}/reservations/export", requirePermission(store, webauth.PermViewStatus, handleReservationsExport(ref)))
	mux.HandleFunc("POST /scopes/{name}/reservations/bulk", requirePermission(store, webauth.PermEditScopes, handleReservationsBulk(ref)))
	mux.HandleFunc("POST /scopes/{name}/leases/bulk", requirePermission(store, webauth.PermEditScopes, handleLeasesBulk(ref)))
	mux.HandleFunc("POST /scopes/{name}/reservations/delete", requirePermission(store, webauth.PermEditScopes, deleteReservationFormHandler(ref)))
	mux.HandleFunc("POST /scopes/{name}/reservations/change-mac", requirePermission(store, webauth.PermEditScopes, changeReservationMACFormHandler(ref)))
	mux.HandleFunc("POST /scopes/{name}/leases/release", requirePermission(store, webauth.PermEditScopes, releaseLeaseFormHandler(ref)))
	mux.HandleFunc("POST /paths/reset", requirePermission(store, webauth.PermEditConfig, handleReliabilityResetPost(ref)))
	mux.HandleFunc("POST /scopes/{name}/config", requirePermission(store, webauth.PermEditScopes, handleScopeConfigPost(ref)))
	mux.HandleFunc("POST /scopes/{name}/toggle-disabled", requirePermission(store, webauth.PermEditScopes, handleScopeDisableToggle(ref)))
	mux.HandleFunc("POST /scopes/{name}/move", requirePermission(store, webauth.PermEditScopes, handleScopeMove(ref)))
	mux.HandleFunc("POST /scopes/{name}/rebalance", requirePermission(store, webauth.PermEditScopes, handleScopeRebalance(ref)))
	mux.HandleFunc("POST /scopes/{name}/move-to-node", requirePermission(store, webauth.PermEditScopes, handleScopeMoveToNode(ref)))
	mux.HandleFunc("POST /scopes/bulk", requirePermission(store, webauth.PermEditScopes, handleScopesBulk(ref)))
	mux.HandleFunc("GET /scopes/bulk/download/{id}", requirePermission(store, webauth.PermEditScopes, handleScopesBulkDownload()))
	mux.HandleFunc("POST /scopes/rebalance-all", requirePermission(store, webauth.PermEditScopes, handleScopeRebalanceAll(ref)))
	mux.HandleFunc("POST /scopes/{name}/copy", requirePermission(store, webauth.PermEditScopes, handleScopeCopy(ref)))
	mux.HandleFunc("POST /scopes/{name}/delete", requirePermission(store, webauth.PermEditScopes, handleScopeDelete(ref)))
	mux.HandleFunc("/probes", requirePermission(store, webauth.PermViewStatus, handleProbes(ref)))
	mux.HandleFunc("/probes/{scope}/{worker}", requirePermission(store, webauth.PermViewStatus, handleProbeDetail(ref)))
	mux.HandleFunc("POST /probes/{scope}/{worker}/refresh", requirePermission(store, webauth.PermViewStatus, handleProbeRefresh(ref)))
	mux.HandleFunc("POST /probes/bulk", requirePermission(store, webauth.PermEditScopes, handleProbesBulk(ref)))
	mux.HandleFunc("POST /probes/bulk/now", requirePermission(store, webauth.PermViewStatus, handleProbesBulkNow(ref)))
	mux.HandleFunc("POST /probes/{scope}/toggle-probe", requirePermission(store, webauth.PermEditScopes, handleProbeToggle(ref)))
	mux.HandleFunc("GET /probes/vlans", requirePermission(store, webauth.PermViewStatus, handleVLANsSeen(ref, store)))
	mux.HandleFunc("POST /probes/vlans/ignore", requirePermission(store, webauth.PermEditScopes, handleVLANIgnore(repl, ref)))
	mux.HandleFunc("POST /probes/vlans/clients", requirePermission(store, webauth.PermEditScopes, handleVLANClients(ref)))
	mux.HandleFunc("POST /probes/vlans/scope", requirePermission(store, webauth.PermEditScopes, handleVLANScope(ref)))
	mux.HandleFunc("GET /probes/history", requirePermission(store, webauth.PermViewStatus, handleProbeHistory(ref)))
	mux.HandleFunc("POST /probes/history", requirePermission(store, webauth.PermEditConfig, handleProbeHistorySettings(ref)))
	mux.HandleFunc("POST /probes/manual/add", requirePermission(store, webauth.PermEditConfig, handleManualProbeAdd(ref)))
	mux.HandleFunc("POST /probes/manual/ack", requirePermission(store, webauth.PermEditConfig, handleManualProbeAck(ref)))
	mux.HandleFunc("POST /probes/manual/remove", requirePermission(store, webauth.PermEditConfig, handleManualProbeRemove(ref)))
	mux.HandleFunc("POST /probes/settings", requirePermission(store, webauth.PermEditConfig, handleProbeSettingsPost(ref)))
	mux.HandleFunc("GET /probes/dns-checks/names", requirePermission(store, webauth.PermEditConfig, handleDNSCheckNames(ref)))
	mux.HandleFunc("POST /probes/dns-checks/lint", requirePermission(store, webauth.PermEditConfig, handleDNSChecksLint()))
	mux.HandleFunc("POST /probes/pin", requirePermission(store, webauth.PermEditConfig, handleProbePin(*cfgPath, ref)))
	mux.HandleFunc("POST /probes/pin-now", requirePermission(store, webauth.PermEditConfig, handleProbePinNow(*cfgPath, ref)))
	mux.HandleFunc("POST /probes/plain-http", requirePermission(store, webauth.PermEditConfig, handleProbePlainHTTP(ref)))
	mux.HandleFunc("POST /probes/tls/upload", requirePermission(store, webauth.PermEditConfig, handleProbeCertUpload(*cfgPath, ref)))
	mux.HandleFunc("POST /probes/unpin", requirePermission(store, webauth.PermEditConfig, handleProbeUnpin(*cfgPath, ref)))
	mux.HandleFunc("/topology", requirePermission(store, webauth.PermViewStatus, handleTopology(ref)))
	mux.HandleFunc("/daemons", requirePermission(store, webauth.PermViewStatus, handleDaemons(ref)))
	mux.HandleFunc("GET /stats", requirePermission(store, webauth.PermViewStatus, handleStats(ref)))
	mux.HandleFunc("/daemons/{node}/{unit}/restart/confirm", requirePermission(store, webauth.PermEditConfig, handleDaemonRestartConfirm(ref)))
	mux.HandleFunc("POST /daemons/{node}/{unit}/restart", requirePermission(store, webauth.PermEditConfig, handleDaemonRestart(ref)))
	mux.HandleFunc("/logs", requirePermission(store, webauth.PermViewStatus, handleLogs(ref)))
	mux.HandleFunc("/logs/dnsmasq/{node}/{scope}", requirePermission(store, webauth.PermViewStatus, handleDnsmasqLogView(ref)))
	mux.HandleFunc("/logs/daemon/{node}/{unit}", requirePermission(store, webauth.PermViewStatus, handleDaemonLogView(ref)))
	mux.HandleFunc("/config", requirePermission(store, webauth.PermViewStatus, handleConfigGet(ref)))
	mux.HandleFunc("POST /config", requirePermission(store, webauth.PermEditConfig, handleConfigPost(ref)))
	mux.HandleFunc("/config/scopes", requirePermission(store, webauth.PermViewStatus, handleScopesConfigGet(ref)))
	mux.HandleFunc("POST /config/scopes", requirePermission(store, webauth.PermEditScopes, handleScopesConfigPost(ref)))
	mux.HandleFunc("/config/dns", requirePermission(store, webauth.PermViewStatus, handleDHCPDNSConfigGet(ref, templates)))
	mux.HandleFunc("POST /hosts/check", requirePermission(store, webauth.PermEditScopes, handleHostsCheck(ref)))
	mux.HandleFunc("GET /hosts/vendors", requirePermission(store, webauth.PermViewStatus, handleVendors(ref)))
	mux.HandleFunc("GET /hosts/vendors.csv", requirePermission(store, webauth.PermViewStatus, handleVendorsCSV(ref)))
	mux.HandleFunc("/hosts", requirePermission(store, webauth.PermViewStatus, handleHosts(ref)))
	mux.HandleFunc("POST /names/test", requirePermission(store, webauth.PermViewStatus, handleNameTest(ref)))
	mux.HandleFunc("/simulator", requirePermission(store, webauth.PermViewStatus, handleSimulator(ref)))
	mux.HandleFunc("GET /config/database", requirePermission(store, webauth.PermViewStatus, handleDatabase(ref)))
	mux.HandleFunc("GET /dns/store", requirePermission(store, webauth.PermViewStatus, handleDNSStore(ref)))
	mux.HandleFunc("POST /dns/store/import", requirePermission(store, webauth.PermEditConfig, handleDNSStoreImport(ref)))
	mux.HandleFunc("POST /data-import/retry", requirePermission(store, webauth.PermEditConfig, handleDataImport(ref, "retry")))
	mux.HandleFunc("POST /data-import/dismiss", requirePermission(store, webauth.PermEditConfig, handleDataImport(ref, "dismiss")))
	mux.HandleFunc("POST /dns/store/cutover", requirePermission(store, webauth.PermEditConfig, handleDNSStoreCutover(ref)))
	mux.HandleFunc("/config/dhcp", requirePermission(store, webauth.PermViewStatus, handleDHCPDNSConfigGet(ref, templates)))
	mux.HandleFunc("/config/access", requirePermission(store, webauth.PermViewStatus, handleAccessPage(ref, "networks")))
	mux.HandleFunc("/config/access/hosts", requirePermission(store, webauth.PermViewStatus, handleAccessPage(ref, "hosts")))
	mux.HandleFunc("/config/access/blocked", requirePermission(store, webauth.PermViewStatus, handleAccessPage(ref, "blocked")))
	mux.HandleFunc("/config/access/report", requirePermission(store, webauth.PermViewStatus, handleAccessPage(ref, "report")))
	mux.HandleFunc("POST /config/access/save", requirePermission(store, webauth.PermEditConfig, handleAccessSave(ref)))
	mux.HandleFunc("POST /config/dns", requirePermission(store, webauth.PermEditScopes, handleDNSConfigPost(ref)))
	mux.HandleFunc("POST /config/dhcp", requirePermission(store, webauth.PermEditScopes, handleDHCPConfigPost(ref)))
	mux.HandleFunc("GET /config/domains", requirePermission(store, webauth.PermViewStatus, handleDomainEditor(ref, templates)))
	mux.HandleFunc("POST /config/domains/drafts/stage", requirePermission(store, webauth.PermEditScopes, handleDraftsStage(ref)))
	mux.HandleFunc("POST /config/domains/drafts/discard", requirePermission(store, webauth.PermEditScopes, handleDraftsDiscard(ref)))
	mux.HandleFunc("GET /config/domains/{name}/drafts/check", requirePermission(store, webauth.PermEditScopes, handleDraftsCheck(ref)))
	mux.HandleFunc("POST /config/domains/{name}/template", requirePermission(store, webauth.PermEditScopes, handleDomainMakeTemplate(ref, templates)))
	mux.HandleFunc("POST /config/domains/{name}/mail", requirePermission(store, webauth.PermEditScopes, handleDomainMailPreview(ref)))
	mux.HandleFunc("POST /config/domains/{name}/apply", requirePermission(store, webauth.PermEditScopes, handleDomainApplyPreview(ref, templates)))
	mux.HandleFunc("GET /config/domains/{name}/export", requirePermission(store, webauth.PermViewStatus, handleDomainExport(ref)))
	mux.HandleFunc("POST /config/domains/{name}/import", requirePermission(store, webauth.PermEditScopes, handleDomainImportPreview(ref)))
	mux.HandleFunc("POST /config/domains/{name}/import/stage", requirePermission(store, webauth.PermEditScopes, handleDomainImportStage(ref)))
	mux.HandleFunc("POST /config/domains/{name}/records/add", requirePermission(store, webauth.PermEditScopes, handleDomainRecordAdd(ref)))
	mux.HandleFunc("POST /config/domains/{name}/records/edit", requirePermission(store, webauth.PermEditScopes, handleDomainRecordEdit(ref)))
	mux.HandleFunc("POST /config/domains/{name}/records/delete", requirePermission(store, webauth.PermEditScopes, handleDomainRecordDelete(ref)))
	mux.HandleFunc("GET /config/domains/import", requirePermission(store, webauth.PermEditScopes, handleDomainImportAllForm(ref)))
	mux.HandleFunc("POST /config/domains/import", requirePermission(store, webauth.PermEditScopes, handleDomainImportAllPreview(ref)))
	mux.HandleFunc("POST /config/domains/import/stage", requirePermission(store, webauth.PermEditScopes, handleDomainImportAllStage(ref)))
	mux.HandleFunc("POST /config/domains/new", requirePermission(store, webauth.PermEditScopes, handleLocalDomainAddPost(ref)))
	mux.HandleFunc("POST /config/domains/{name}/bulk", requirePermission(store, webauth.PermEditScopes, handleDomainBulk(ref)))
	mux.HandleFunc("POST /config/domains/{name}/bulk/stage", requirePermission(store, webauth.PermEditScopes, handleDomainBulkStage(ref)))
	mux.HandleFunc("POST /config/domains/{name}/ttl", requirePermission(store, webauth.PermEditScopes, handleDomainTTL(ref)))
	mux.HandleFunc("POST /config/domains/{name}/delete", requirePermission(store, webauth.PermEditScopes, handleLocalDomainDeletePost(ref)))
	mux.HandleFunc("POST /config/domains/{name}/fork", requirePermission(store, webauth.PermEditScopes, handleLocalDomainForkPost(ref)))
	mux.HandleFunc("POST /config/domains/{name}/unlink", requirePermission(store, webauth.PermEditScopes, handleLocalDomainUnlinkPost(ref)))
	mux.HandleFunc("POST /config/probe-parallel", requirePermission(store, webauth.PermEditConfig, handleProbeParallelPost(ref)))
	mux.HandleFunc("/config/export", requirePermissionOrToken(store, webauth.PermEditConfig, ref, handleConfigExport(ref)))
	mux.HandleFunc("/backup", requirePermission(store, webauth.PermViewStatus, handleBackup(ref)))
	mux.HandleFunc("GET /support-file", requirePermission(store, webauth.PermEditConfig, handleSupportFile(ref, store)))
	mux.HandleFunc("POST /backup/settings", requirePermission(store, webauth.PermEditConfig, handleBackupSettingsPost(ref, store)))
	mux.HandleFunc("POST /backup/create", requirePermission(store, webauth.PermEditConfig, handleBackupCreatePost(ref, store)))
	mux.HandleFunc("GET /backup/download/{node}/{name}", requirePermissionOrToken(store, webauth.PermEditConfig, ref, handleBackupDownload(ref)))
	mux.HandleFunc("GET /backup/list", requirePermissionOrToken(store, webauth.PermViewStatus, ref, handleBackupListAPI(ref)))
	mux.HandleFunc("POST /backup/delete/{node}/{name}", requirePermission(store, webauth.PermEditConfig, handleBackupDeletePost(ref)))
	mux.HandleFunc("POST /backup/delete-group/{name}", requirePermission(store, webauth.PermEditConfig, handleBackupDeleteGroup(ref)))
	mux.HandleFunc("GET /backup/restore", requirePermission(store, webauth.PermEditConfig, handleBackupRestoreGet(ref)))
	mux.HandleFunc("POST /backup/restore", requirePermission(store, webauth.PermEditConfig, handleBackupRestorePost(ref)))
	// Security tab: API tokens.
	mux.HandleFunc("/security", requirePermission(store, webauth.PermViewStatus, handleSecurityGet(ref)))
	mux.HandleFunc("POST /security", requirePermission(store, webauth.PermEditConfig, handleSecurityPost(ref)))
	// Scope general options: scope VIP preference and new-scope defaults.
	mux.HandleFunc("/scopes/options", requirePermission(store, webauth.PermViewStatus, handleScopeDefaultsGet(ref)))
	mux.HandleFunc("POST /scopes/options", requirePermission(store, webauth.PermEditScopes, handleScopeDefaultsPost(ref)))
	mux.HandleFunc("GET /scopes/move-all", requirePermission(store, webauth.PermEditScopes, handleMoveAllForm(ref)))
	mux.HandleFunc("POST /scopes/move-all/check", requirePermission(store, webauth.PermEditScopes, handleMoveAllCheck(ref)))
	mux.HandleFunc("POST /scopes/move-all/apply", requirePermission(store, webauth.PermEditScopes, handleMoveAllApply(ref)))
	mux.HandleFunc("GET /scopes/batch", requirePermission(store, webauth.PermViewStatus, handleScopesBatch(ref, templates)))
	mux.HandleFunc("POST /scopes/batch", requirePermission(store, webauth.PermEditScopes, handleScopesBatch(ref, templates)))
	mux.HandleFunc("/scopes/wizard", requirePermission(store, webauth.PermViewStatus, handleScopeWizard(ref, templates)))
	mux.HandleFunc("POST /scopes/wizard", requirePermission(store, webauth.PermEditScopes, handleScopeWizard(ref, templates)))
	mux.HandleFunc("/templates/new", requirePermission(store, webauth.PermViewStatus, handleTemplateNew(ref, templates)))
	mux.HandleFunc("POST /templates/new", requirePermission(store, webauth.PermEditScopes, handleTemplateNew(ref, templates)))
	mux.HandleFunc("/templates/{id}/edit", requirePermission(store, webauth.PermViewStatus, handleTemplateEditGet(ref, templates)))
	mux.HandleFunc("POST /templates/{id}/edit", requirePermission(store, webauth.PermEditScopes, handleTemplateEditPost(ref, templates)))
	mux.HandleFunc("POST /templates/{id}/delete", requirePermission(store, webauth.PermEditScopes, handleTemplateDelete(ref, templates)))
	mux.HandleFunc("/optionsets", requirePermission(store, webauth.PermViewStatus, handleOptionSets(templates)))
	mux.HandleFunc("/optionsets/new", requirePermission(store, webauth.PermViewStatus, handleOptionSetNew(ref, templates)))
	mux.HandleFunc("POST /optionsets/new", requirePermission(store, webauth.PermEditScopes, handleOptionSetNew(ref, templates)))
	mux.HandleFunc("/optionsets/{id}/edit", requirePermission(store, webauth.PermViewStatus, handleOptionSetEdit(ref, templates)))
	mux.HandleFunc("POST /optionsets/{id}/edit", requirePermission(store, webauth.PermEditScopes, handleOptionSetEdit(ref, templates)))
	mux.HandleFunc("POST /optionsets/{id}/delete", requirePermission(store, webauth.PermEditScopes, handleOptionSetDelete(ref, templates)))
	mux.HandleFunc("/rollout", requirePermission(store, webauth.PermViewStatus, handleRollout(ref, templates)))
	mux.HandleFunc("POST /rollout", requirePermission(store, webauth.PermEditScopes, handleRollout(ref, templates)))
	mux.HandleFunc("/groups", requirePermission(store, webauth.PermViewStatus, handleScopeGroups(templates)))
	mux.HandleFunc("/groups/new", requirePermission(store, webauth.PermViewStatus, handleScopeGroupNew(ref, templates)))
	mux.HandleFunc("POST /groups/new", requirePermission(store, webauth.PermEditScopes, handleScopeGroupNew(ref, templates)))
	mux.HandleFunc("/groups/{id}/edit", requirePermission(store, webauth.PermViewStatus, handleScopeGroupEdit(ref, templates)))
	mux.HandleFunc("POST /groups/{id}/edit", requirePermission(store, webauth.PermEditScopes, handleScopeGroupEdit(ref, templates)))
	mux.HandleFunc("POST /groups/{id}/delete", requirePermission(store, webauth.PermEditScopes, handleScopeGroupDelete(ref, templates)))
	// /pending: candidate review and commit (pending.go).
	mux.HandleFunc("/pending", requirePermission(store, webauth.PermViewStatus, handlePending(ref)))
	mux.HandleFunc("GET /api/job", requirePermissionQuiet(store, webauth.PermViewStatus, handleJob(ref)))
	mux.HandleFunc("GET /api/pending-summary", requirePermissionQuiet(store, webauth.PermViewStatus, handlePendingSummary()))
	mux.HandleFunc("GET /api/footer", requirePermissionQuiet(store, webauth.PermViewStatus, handleFooter(ref)))
	mux.HandleFunc("GET /whatsnew", requirePermission(store, webauth.PermViewStatus, handleWhatsNew(ref)))
	mux.HandleFunc("GET /api/whatsnew", requirePermission(store, webauth.PermViewStatus, handleVersionNotes))
	mux.HandleFunc("POST /api/update-check", requirePermission(store, webauth.PermEditConfig, handleUpdateCheckToggle(*cfgPath, ref)))
	mux.HandleFunc("GET /node-colors.css", requirePermissionQuiet(store, webauth.PermViewStatus, handleNodeColorsCSS(ref)))
	mux.HandleFunc("GET /pending/confirm", requirePermission(store, webauth.PermEditScopes, handlePendingConfirm(ref)))
	mux.HandleFunc("POST /pending/commit", requirePermission(store, webauth.PermEditScopes, handlePendingCommit(*cfgPath, ref)))
	mux.HandleFunc("POST /pending/discard", requirePermission(store, webauth.PermEditScopes, handlePendingDiscard(ref)))
	mux.HandleFunc("POST /pending/discard/scopes/{scope}", requirePermission(store, webauth.PermEditScopes, handlePendingDiscardScope(ref)))
	mux.HandleFunc("POST /pending/nodeop/commit", requirePermission(store, webauth.PermEditConfig, handlePendingNodeOpCommit(*cfgPath, ref)))
	mux.HandleFunc("POST /pending/nodeop/discard", requirePermission(store, webauth.PermEditConfig, handlePendingNodeOpDiscard()))
	mux.HandleFunc("/audit", requirePermission(store, webauth.PermViewAudit, handleAudit(ref)))

	// Self-service password change (password.go).
	mux.HandleFunc("/password", requirePermission(store, webauth.PermViewStatus, handlePasswordForm(ref)))
	mux.HandleFunc("POST /password", requirePermission(store, webauth.PermViewStatus, changePasswordFormHandler(ref, store, repl)))
	mux.HandleFunc("POST /internal/password/change", applyPasswordChangeHandler(ref, repl))

	// Users and mail settings (users.go, mail.go), replicated by authsync.go.
	mux.HandleFunc("GET /users", requirePermission(store, webauth.PermViewStatus, handleUsersGet(store)))
	mux.HandleFunc("GET /users/policy", requirePermission(store, webauth.PermEditConfig, handleUsersPolicyGet(store)))
	mux.HandleFunc("POST /users/idle", requirePermission(store, webauth.PermEditConfig, handleUsersIdlePost(store, repl, ref)))
	mux.HandleFunc("POST /users/policy", requirePermission(store, webauth.PermEditConfig, handleUsersPolicyPost(store, repl, ref)))
	mux.HandleFunc("POST /users/new", requirePermission(store, webauth.PermEditConfig, handleUserCreate(store, repl, ref)))
	mux.HandleFunc("GET /users/{name}", requirePermission(store, webauth.PermEditConfig, handleUserEditGet(store)))
	mux.HandleFunc("POST /users/{name}", requirePermission(store, webauth.PermEditConfig, handleUserUpdate(store, repl, ref)))
	mux.HandleFunc("POST /users/{name}/signout", requirePermission(store, webauth.PermEditConfig, handleUserSignout(store, repl, ref)))
	mux.HandleFunc("POST /users/{name}/delete", requirePermission(store, webauth.PermEditConfig, handleUserDelete(store, repl, ref)))
	mux.HandleFunc("GET /config/mail", requirePermission(store, webauth.PermEditConfig, handleMailGet(store)))
	notifyStatePath := func() string { return filepath.Join(filepath.Dir(ref.Load().UsersFile), "notify-state.json") }
	mux.HandleFunc("GET /notify", requirePermission(store, webauth.PermEditConfig, handleNotifyGet(store, ref, notifyStatePath)))
	mux.HandleFunc("POST /notify", requirePermission(store, webauth.PermEditConfig, handleNotifyPost(store, repl, ref, notifyStatePath)))
	mux.HandleFunc("POST /config/mail", requirePermission(store, webauth.PermEditConfig, handleMailPost(store, repl, ref)))
	mux.HandleFunc("POST /internal/auth-doc", repl.handleAuthDocPost)
	mux.HandleFunc("GET /internal/auth-doc/meta", repl.handleAuthDocMeta)
	mux.HandleFunc("GET /internal/auth-doc", repl.handleAuthDocGet)
	mux.HandleFunc("POST /internal/docs/probe-hosts", probeDocHandlers.post)
	mux.HandleFunc("GET /internal/docs/probe-hosts/meta", probeDocHandlers.meta)
	mux.HandleFunc("GET /internal/docs/probe-hosts", probeDocHandlers.get)
	mux.HandleFunc("POST /internal/docs/nodes", nodesDocHandlers.post)
	mux.HandleFunc("GET /internal/docs/nodes/meta", nodesDocHandlers.meta)
	mux.HandleFunc("GET /internal/docs/nodes", nodesDocHandlers.get)
	mux.HandleFunc("POST "+draftsPath, handleDraftsSync(ref))
	mux.HandleFunc("GET "+draftsPath+"/meta", handleDraftsMeta(ref))

	mux.HandleFunc("POST /nodes/probe/add", requirePermission(store, webauth.PermEditConfig, addProbeFormHandler(*cfgPath, ref)))
	mux.HandleFunc("POST /nodes/probe/remove", requirePermission(store, webauth.PermEditConfig, removeProbeFormHandler(*cfgPath, ref)))
	mux.HandleFunc("POST /nodes/replace", requirePermission(store, webauth.PermEditConfig, replaceNodeFormHandler(*cfgPath, ref)))
	mux.HandleFunc("POST /nodes/inspect", requirePermission(store, webauth.PermEditConfig, inspectNodeFormHandler(ref)))
	mux.HandleFunc("POST /nodes/offboard", requirePermission(store, webauth.PermEditConfig, offboardNodeFormHandler(ref, *cfgPath)))
	mux.HandleFunc("POST /nodes/rename", requirePermission(store, webauth.PermEditConfig, renameNodeFormHandler(*cfgPath, ref)))
	mux.HandleFunc("POST /internal/nodes/probe/add", applyProbeAddHandler(*cfgPath, ref))
	mux.HandleFunc("POST /internal/nodes/probe/remove", applyProbeRemoveHandler(*cfgPath, ref))
	mux.HandleFunc("POST /internal/nodes/rename", applyRenameHandler(*cfgPath, ref))
	mux.HandleFunc("POST "+tokenHandoverPath, applyTokenHandoverHandler(*cfgPath, ref))
	mux.HandleFunc("POST /internal/web/vip-host", applyVIPHostHandler(*cfgPath, ref))
	mux.HandleFunc("POST /internal/nodes/remove", applyNodeRemoveHandler(*cfgPath, ref))
	mux.HandleFunc("POST /internal/nodes/replace", applyNodeReplaceHandler(*cfgPath, ref))

	var handler http.Handler = mux
	scheme := "http"
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		scheme = "https"
	}
	// vip_host is read live from ref on every request: a committed mgmt
	// VIP change updates it without restarting dnshived-web.
	liveVIPHost := func() string { return ref.Load().VIPHost }
	{
		_, port, err := net.SplitHostPort(cfg.ListenAddr)
		if err != nil {
			port = cfg.ListenAddr
		}
		if cfg.VIPHost != "" {
			log.Printf("[INIT] non-VIP requests will redirect to %s://%s", scheme, net.JoinHostPort(cfg.VIPHost, port))
		}
		if len(cfg.ExternalHosts) > 0 {
			log.Printf("[INIT] also serving (never redirecting) reverse-proxy host(s): %s", strings.Join(cfg.ExternalHosts, ", "))
		}
		floating := func(host string) bool {
			var nodeHosts []string
			for _, n := range nodesIncludingSelf(ref.Load()) {
				if h, _, err := net.SplitHostPort(n.Addr); err == nil {
					nodeHosts = append(nodeHosts, h)
				}
			}
			return floatingMgmtAddr(nodeHosts, host)
		}
		handler = vipHostMiddleware(liveVIPHost, cfg.ExternalHosts, scheme, port, mux, floating)
	}
	allowedOrigins := func() []string { return append([]string{ref.Load().VIPHost}, cfg.ExternalHosts...) }
	handler = accessGuard(securityHeaders(sameOriginGuard(allowedOrigins, limitBody(compressResponses(withLanguage(withErrorPages(handler)))))))
	primeAccess(ref)
	go runAccessRefresh(context.Background(), ref)
	go runProbeNodesCheck(context.Background(), ref)

	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		if cfg.HTTPAddr != "" {
			go func() {
				redirectMux := http.NewServeMux()
				redirectMux.HandleFunc("/", redirectToHTTPS(cfg.ListenAddr, liveVIPHost))
				log.Printf("[http] listening on %s (redirects to https)", cfg.HTTPAddr)
				if err := newServer(cfg.HTTPAddr, accessGuard(securityHeaders(redirectMux))).ListenAndServe(); err != nil {
					log.Printf("[ERROR] http redirect listener on %s: %v", cfg.HTTPAddr, err)
				}
			}()
		}
		// :80/:443 are the bootstrap wizard's ports.
		portRedirect := accessGuard(securityHeaders(redirectToHTTPS(cfg.ListenAddr, liveVIPHost)))
		go serveRedirectWithRetry(memberHTTPAddr, "", "", portRedirect)
		go serveRedirectWithRetry(memberHTTPSAddr, cfg.TLSCert, cfg.TLSKey, portRedirect)
		log.Printf("[http] listening on %s (TLS)", cfg.ListenAddr)
		log.Fatal(newServer(cfg.ListenAddr, handler).ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey))
	} else {
		log.Printf("[http] listening on %s", cfg.ListenAddr)
		log.Fatal(newServer(cfg.ListenAddr, handler).ListenAndServe())
	}
}
