// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/loglevel"
	"dnshived/internal/relayrender"
)

// A dnsmasq configuration is tested before it replaces the running one: a file dnsmasq refuses would take central
// DNS or DHCP down at the restart.

const (
	dnsmasqTestTimeout = 20 * time.Second
	// dnsmasqBadConfig is dnsmasq's exit status for a configuration it cannot accept.
	dnsmasqBadConfig = 1
)

var dnsmasqBinary = "/usr/sbin/dnsmasq"

// testDnsmasqConfig returns dnsmasq's complaint about the file, or "". An error means the test could not be done.
var testDnsmasqConfig = func(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsmasqTestTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, dnsmasqBinary, "--test", "--conf-file="+path).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return "", nil
	case errors.As(err, &exit) && exit.ExitCode() == dnsmasqBadConfig:
		return strings.TrimSpace(string(out)), nil
	}
	return "", fmt.Errorf("run dnsmasq --test: %w: %s", err, strings.TrimSpace(string(out)))
}

type refusedConfig struct{ hash, why, what string }

// writeTestedConfig puts text at path unless dnsmasq refuses it; then the file stays as it is and why says what
// dnsmasq answered. what names the service in messages. A test that cannot be run does not block the write.
func (a *Agent) writeTestedConfig(what, path, text string) (why string, err error) {
	hash := contentHash(text)
	a.mu.Lock()
	old, known := a.refusedConfigs[path]
	a.mu.Unlock()
	if known && old.hash == hash {
		return old.why, nil
	}
	candidate := path + ".new"
	if err := atomicWriteFile(candidate, []byte(text), 0640); err != nil {
		return "", err
	}
	defer os.Remove(candidate) // the next write replaces a leftover anyway
	why, terr := testDnsmasqConfig(candidate)
	if terr != nil {
		loglevel.Warnf("[AGENT:WARN] %s: the new configuration is used untested: %v", what, terr)
	}
	if why != "" {
		why = quoteRefusedLine(why, candidate, text)
		loglevel.Warnf("[AGENT:ERROR] %s: dnsmasq refuses the new configuration, the previous one stays: %s", what, why)
		a.mu.Lock()
		if a.refusedConfigs == nil {
			a.refusedConfigs = map[string]refusedConfig{}
		}
		a.refusedConfigs[path] = refusedConfig{hash: hash, why: why, what: what}
		a.mu.Unlock()
		return why, nil
	}
	// Written anew rather than renamed: atomicWriteFile keeps the file's security label.
	if err := atomicWriteFile(path, []byte(text), 0640); err != nil {
		return "", err
	}
	a.mu.Lock()
	delete(a.refusedConfigs, path)
	a.mu.Unlock()
	return "", nil
}

// quoteRefusedLine adds the line dnsmasq points at: the tested file is gone once the message is read.
func quoteRefusedLine(why, path, text string) string {
	_, rest, ok := strings.Cut(why, " at line ")
	num, file, ok2 := strings.Cut(rest, " of ")
	n, err := strconv.Atoi(num)
	lines := strings.Split(text, "\n")
	if !ok || !ok2 || err != nil || !strings.HasPrefix(file, path) || n < 1 || n > len(lines) {
		return why
	}
	return fmt.Sprintf("%s: %q", why, lines[n-1])
}

// keepPreviousConfig is what an apply does after a refusal: a running service is left alone, a stopped one is
// started on the previous file.
func (a *Agent) keepPreviousConfig(path, unit, why string, restart func() (bool, error)) (restarted, throttled bool, err error) {
	if a.unitActive(unit) {
		return false, false, nil
	}
	if _, err := os.Stat(path); err != nil {
		return false, false, fmt.Errorf("dnsmasq refuses the configuration and there is no previous one: %s", why)
	}
	throttled, err = restart()
	return err == nil, throttled, err
}

// noteOwnDHCPUnused records, and logs once, the scopes set to our DHCP server whose data it cannot take: they are
// forwarded to dnsmasq instead.
func (a *Agent) noteOwnDHCPUnused(cluster config.Cluster) {
	now := map[string]string{}
	for name, sc := range cluster.Scopes {
		if !sc.DHCPLocalServer {
			continue
		}
		if why := relayrender.ServeCheck(cluster, name); why != "" {
			now[name] = why
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for name, why := range now {
		if a.ownDHCPUnused[name] != why {
			loglevel.Warnf("[AGENT:WARN] scope %s: our DHCP server cannot take it, dnsmasq answers instead: %s", name, why)
		}
	}
	a.ownDHCPUnused = now
}

// RefusedConfigs reports what is configured but not in use: files dnsmasq refuses and scopes our DHCP server
// cannot take.
func (a *Agent) RefusedConfigs() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, r := range a.refusedConfigs {
		out = append(out, fmt.Sprintf("config_refused %s: dnsmasq refuses the new configuration, the previous one stays in use (%s)", r.what, r.why))
	}
	for scope, why := range a.ownDHCPUnused {
		out = append(out, fmt.Sprintf("scope %s: own_dhcp_unused %s", scope, why))
	}
	out = append(out, a.skippedOptions...)
	slices.Sort(out)
	return out
}
