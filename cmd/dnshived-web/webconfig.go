// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
)

// NodeConfig is one cluster node dnshived-web talks to.
type NodeConfig struct {
	Name        string `json:"name"`
	Addr        string `json:"addr"`        // host:port
	TLS         bool   `json:"tls"`         // use https:// when true
	AdminToken  string `json:"admin_token"` // Bearer token, admin role, for POST endpoints
	DisplayName string `json:"display_name,omitempty"`
	// Color is a custom #rrggbb for the node's dot; empty uses the theme's default for its role.
	Color string `json:"color,omitempty"`

	// TLSPort and TLSFingerprint are set for a probe host that has been pinned; a pinned probe is
	// reached only over HTTPS on TLSPort, and only with the certificate whose fingerprint is TLSFingerprint.
	TLSPort        string `json:"tls_port,omitempty"`
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
}

// displayName returns n's cosmetic DisplayName when set, falling back to
// its real Name.
func (n NodeConfig) displayName() string {
	if n.DisplayName != "" {
		return n.DisplayName
	}
	return n.Name
}

// WebConfig is cmd/dnshived-web's own config file.
type WebConfig struct {
	ListenAddr string       `json:"listen_addr"`
	HTTPAddr   string       `json:"http_addr,omitempty"`
	TLSCert    string       `json:"tls_cert,omitempty"`
	TLSKey     string       `json:"tls_key,omitempty"`
	UsersFile  string       `json:"users_file"`
	Nodes      []NodeConfig `json:"nodes"`

	// TemplatesFile is the named DHCP-option-set / DNS-record-set template
	// library (templates.go, scope_wizard.go).
	TemplatesFile string `json:"templates_file,omitempty"`

	// UpdateCheck turns on the once-a-day look at GitHub for a newer release;
	// absent means off and no request is made.
	UpdateCheck bool `json:"update_check,omitempty"`

	// VIPHost is the mgmt VIP's hostname or bare IP (no port).
	VIPHost string `json:"vip_host,omitempty"`

	ExternalHosts []string `json:"external_hosts,omitempty"`

	ProbeHosts []NodeConfig `json:"probe_hosts,omitempty"`

	// ProbeHostsVersion and the three fields after it are the revision stamp of the replicated
	// probe-host list (probehostsdoc.go); version 0 means never replicated.
	ProbeHostsVersion   int64  `json:"probe_hosts_version,omitempty"`
	ProbeHostsUpdatedAt string `json:"probe_hosts_updated_at,omitempty"`
	ProbeHostsOrigin    string `json:"probe_hosts_origin,omitempty"`
	ProbeHostsHash      string `json:"probe_hosts_hash,omitempty"`

	// NodesVersion and the three fields after it are the revision stamp of the replicated core node list
	// (nodesdoc.go); version 0 means never replicated.
	NodesVersion   int64  `json:"nodes_version,omitempty"`
	NodesUpdatedAt string `json:"nodes_updated_at,omitempty"`
	NodesOrigin    string `json:"nodes_origin,omitempty"`
	NodesHash      string `json:"nodes_hash,omitempty"`

	CoordinatorNode *NodeConfig `json:"coordinator,omitempty"`

	SelfAdminToken string `json:"self_admin_token,omitempty"`
	// TokenHandover lists the other web instances still to be told a changed admin token.
	TokenHandover []tokenHandover `json:"token_handover,omitempty"`

	// WebHelperSocket is dnshived-web-helper's Unix socket
	// (internal/webhelper).
	WebHelperSocket string `json:"web_helper_socket,omitempty"`

	// SelfDisplayName is this instance's OWN cosmetic nickname.
	SelfDisplayName string `json:"self_display_name,omitempty"`
	// SelfColor is this instance's own custom dot colour.
	SelfColor string `json:"self_color,omitempty"`
}

func loadWebConfig(path string) (*WebConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read web config %s: %w", path, err)
	}
	var c WebConfig
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse web config: %w", err)
	}
	if c.ListenAddr == "" {
		return nil, fmt.Errorf("listen_addr is required")
	}
	if c.UsersFile == "" {
		return nil, fmt.Errorf("users_file is required")
	}
	if c.TemplatesFile == "" {
		c.TemplatesFile = "/etc/dnshived/web-templates.json"
	}
	if c.WebHelperSocket == "" {
		c.WebHelperSocket = "/run/dnshived/web-helper.sock"
	}
	for i, n := range c.Nodes {
		if n.Name == "" {
			return nil, fmt.Errorf("nodes[%d]: name is required", i)
		}
		if n.Addr == "" {
			return nil, fmt.Errorf("nodes[%d]: addr is required", i)
		}
	}
	return &c, nil
}

func (n NodeConfig) baseURL() string {
	if n.TLSFingerprint != "" {
		return "https://" + n.tlsAddr()
	}
	scheme := "http"
	if n.TLS {
		scheme = "https"
	}
	return scheme + "://" + n.Addr
}

// tlsAddr is the host:port of a pinned probe's TLS API: Addr's host with TLSPort.
func (n NodeConfig) tlsAddr() string {
	host, _, err := net.SplitHostPort(n.Addr)
	if err != nil {
		host = n.Addr
	}
	return net.JoinHostPort(host, n.TLSPort)
}
