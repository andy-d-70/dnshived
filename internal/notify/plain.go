// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package notify

import (
	"regexp"
	"strings"
)

type plainText struct{ title, meaning string }

var plainByPrefix = map[string]plainText{
	"AGENT:UNSERVED":        {"A scope has no DHCP server", "Clients in this network get no address until a core serves the scope again."},
	"AGENT:STANDALONE":      {"A core serves on its own", "It cannot reach the other cores and serves alone because it still reaches its reachability targets. Check the network between the cores."},
	"DESIRED:SPLIT":         {"The cores disagree about who serves which scope", "Each scope is still served by at most one core. This normally settles within minutes; if it stays, check the network between the cores."},
	"AGENT:TOKEN_DENY":      {"A core did not get permission to serve a scope", "The other cores did not confirm it, so it keeps DHCP closed there to avoid two servers. Normally another core serves the scope."},
	"AGENT:DRIFT":           {"A core repaired a difference from the configuration", "A service, address or setting did not match the configuration and was put right. If it repeats for the same scope, check that core."},
	"AGENT:HEALED":          {"A difference from the configuration is repaired", ""},
	"AGENT:TOKEN_EXPIRE":    {"A core's permission to serve a scope ran out", "It stops serving the scope until it is confirmed again; normally another core takes over."},
	"AGENT:RATE_LIMIT":      {"A client sent too many requests", "The extra requests were dropped; the client still gets answers at the normal rate."},
	"AGENT:SANITY":          {"A core found a problem in a self check", "The example says what did not match."},
	"AGENT:WARN":            {"A core reported a warning", "Nothing is down; the example says what the core noticed."},
	"AGENT:BACKUP":          {"Backup written", ""},
	"AGENT:LEASESYNC":       {"Leases restored from a backup", ""},
	"AGENT:RELIABILITY":     {"Reliability history restored or reset", ""},
	"AGENT:DECOMMISSION":    {"A scope was removed", "It was taken out of the configuration and its network setup removed from the cores."},
	"FSM:TRANSITION":        {"A core changed its cluster state", "STABLE means it works with the others; ISOLATED means it lost them for now and returns to STABLE on its own."},
	"OUTAGE":                {"A core holds back", "It waits until it agrees with the other cores about the configuration before it serves."},
	"CUTOVER":               {"A scope was switched to the own DHCP server without all checks", "Someone forced the switch. Watch the clients of that scope."},
	"DNSMASQ":               {"The DHCP and DNS server reported a problem", "dnsmasq wrote this to its log for the scope."},
	"CONFIG:WARN":           {"The configuration has a point to check", "It was accepted and is in use."},
	"PROBE:DHCP_FAIL":       {"No DHCP answer in a scope", "A probe host asked for an address in this network and got no valid answer. Clients there may not get an address."},
	"PROBE:DHCP_OK":         {"DHCP answers again in a scope", ""},
	"PROBE:DNS_FAIL":        {"A DNS check failed in a scope", "A probe host's DNS question was not answered as expected. Clients there may not resolve names."},
	"PROBE:DNS_OK":          {"DNS answers again in a scope", ""},
	"PROBE:WATCH_FAIL":      {"A watched network check failed", "A check set up on the Probes page found a problem; the example says which."},
	"PROBE:WATCH_OK":        {"A watched network check passes again", ""},
	"PROBE:ROGUE":           {"A foreign DHCP server answers", "A probe host got an answer from a DHCP server outside the cluster. Clients may get wrong addresses or a wrong gateway. Find the device and switch it off."},
	"DHCP:ROGUE":            {"A foreign DHCP server answers", "A core heard a DHCP server outside the cluster. Clients may get wrong addresses or a wrong gateway. Find the device and switch it off."},
	"DHCP:UNANSWERED":       {"DHCP requests get no answer", "A core that does not serve this scope heard requests nobody answered. Check the serving core and the network."},
	"STORE:PROBLEM":         {"A replicated store has a problem", "The example says which store on which core."},
	"PROBEHOST:UNREACHABLE": {"A probe host does not answer", "Its checks are not running or cannot be read."},
}

// plainByMessage overrides the text of a kind when the event says something else than its usual case.
var plainByMessage = []struct {
	prefix, start string
	text          plainText
}{
	{"AGENT:BACKUP", "automated backup failed", plainText{"A backup failed", "No backup was written this time. The next one is tried on schedule; check the disk and the backup settings."}},
	{"AGENT:BACKUP", "automated backup written", plainText{"Backup written", ""}},
	{"AGENT:DECOMMISSION", "failed to persist", plainText{"A scope removal was not saved completely", "The scope is gone, but the core could not record it; it may try to remove it again after a restart."}},
	{"OUTAGE", "scopes are held", plainText{"Scopes are held back", "A core keeps these scopes closed until the cores agree on the configuration again. Clients there get no new addresses meanwhile."}},
}

// compactKinds are routine events whose message already says everything: they
// show as one "Title: message" line.
var compactKinds = map[string]string{"AGENT:BACKUP": "automated backup written: "}

var vrrpCoherence = regexp.MustCompile(`gate_vrrp_coherence\s+DHCP gate is open but VRRP state is (\w+), not (\w+)`)

// Plain returns a title and a meaning in everyday words for an event kind,
// and rewrites internal check names inside the example message. An unknown
// kind keeps its own name as the title.
func Plain(prefix, message string) (title, meaning, example string) {
	example = vrrpCoherence.ReplaceAllString(message, "this core may answer DHCP but does not hold the scope's address (VRRP state $1, expected $2)")
	example = strings.Replace(example, "gate_closed", "the DHCP gate is closed", 1)
	for _, m := range plainByMessage {
		if m.prefix == prefix && strings.HasPrefix(message, m.start) {
			return m.text.title, m.text.meaning, example
		}
	}
	if t, ok := plainByPrefix[prefix]; ok {
		return t.title, t.meaning, example
	}
	return prefix, "", example
}

// Lead is the one plain sentence an alert of this impact opens with.
func (i Impact) Lead() string {
	switch i {
	case ClusterAtRisk:
		return "Not enough cores answer for a majority. The cluster cannot make changes and may stop serving."
	case NodeLost:
		return "One core does not answer. The other cores carry DHCP and DNS."
	case ServiceDegraded:
		return "Part of the service is not working."
	case Warning:
		return "Nothing is down, but this needs a look."
	case Info:
		return "For your information. Nothing to do."
	}
	return ""
}
