// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package config loads the static cluster configuration.
package config

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"dnshived/internal/access"
	"dnshived/internal/reachtargets"
)

var dhcpLeaseTimePattern = regexp.MustCompile(`^\d+[smhd]?$`)

// scopeColorPattern matches ScopeConfig.Color's only accepted shape.
var scopeColorPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// domainNamePattern is a conservative DNS domain-name syntax check —
// dot-separated labels of letters/digits/hyphens, no leading/trailing
// hyphen per label.
var domainNamePattern = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

var scopeNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// ValidScopeName reports whether name can be used as a scope name.
func ValidScopeName(name string) bool { return scopeNamePattern.MatchString(name) }

// Core role names.
const (
	RoleCore1 = "core-1"
	RoleCore2 = "core-2"
	RoleCore3 = "core-3"
)

// LegacyRoleAliases maps each old worker-a/worker-b/arbiter role value to
// its current equivalent.
var LegacyRoleAliases = map[string]string{
	"worker-a": RoleCore1,
	"worker-b": RoleCore2,
	"arbiter":  RoleCore3,
}

// CurrentSchemaVersion is the config schema version this build
// understands.
const CurrentSchemaVersion = 2

// NodeFileSchema marks a node file: the file a core keeps while the database alone holds the configuration.
const NodeFileSchema = 3

// ErrNodeFile is returned where a node file is read as a configuration.
var ErrNodeFile = errors.New("this is a node file: the configuration is in the database")

// Platform describes the physical network interfaces on this node.
type Platform struct {
	Mgmt    string   `json:"mgmt"`              // management interface — PROTECTED, never touched
	Workers []string `json:"workers,omitempty"` // parent interfaces for VLAN sub-interfaces

	// InterfaceLabels is a purely cosmetic, optional operator-chosen display
	// name per entry in Workers (e.g. "ens19" -> "Interface Office").
	InterfaceLabels map[string]string `json:"interface_labels,omitempty"`

	WorkerOverrides map[string]map[string]string `json:"worker_overrides,omitempty"`

	// Serving switches an interface on or off for serving scopes. Absent: a
	// worker serves, the management interface does not.
	Serving map[string]bool `json:"serving,omitempty"`

	// MgmtOverrides is a role's own management interface name where it
	// differs from Mgmt.
	MgmtOverrides map[string]string `json:"mgmt_overrides,omitempty"`
}

// Serves reports whether iface may carry scopes. Workers do unless switched
// off; the management interface (untagged scopes only, its static address is
// never touched) only when switched on.
func (p *Platform) Serves(iface string) bool {
	if p == nil {
		return false
	}
	if v, ok := p.Serving[iface]; ok {
		return v
	}
	if iface != p.Mgmt {
		return true
	}
	for _, w := range p.Workers {
		if w == iface {
			return true
		}
	}
	return false
}

// ServingInterfaces is every interface a scope may be put on: the serving
// workers in their configured order, then the management interface when it
// serves. Appending it last keeps every worker's position unchanged.
func (p *Platform) ServingInterfaces() []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, w := range p.Workers {
		if p.Serves(w) {
			out = append(out, w)
		}
	}
	if p.Mgmt != "" && p.Serves(p.Mgmt) {
		for _, w := range out {
			if w == p.Mgmt {
				return out
			}
		}
		out = append(out, p.Mgmt)
	}
	return out
}

// MgmtAlias and TrunkAlias are the neutral interface names a new cluster uses; every core maps them to its own
// interfaces through WorkerOverrides and MgmtOverrides.
const MgmtAlias = "mgmt"

// TrunkAlias is the alias of the n-th trunk (1-based).
func TrunkAlias(n int) string { return "trunk" + strconv.Itoa(n) }

var trunkAliasPattern = regexp.MustCompile(`^trunk[1-9][0-9]{0,2}$`)

// IsAlias reports whether name is one of the neutral interface names.
func IsAlias(name string) bool { return name == MgmtAlias || trunkAliasPattern.MatchString(name) }

// LocalName maps a configured name to this host's kernel name; dnshived
// sets it to follow kernel altnames.
var LocalName = func(name string) string { return name }

// ResolveParent returns the LOCAL interface name role should use for the
// given canonical parent (a value straight out of Workers, or a scope's
// own Parent field).
func (p *Platform) ResolveParent(role, canonical string) string {
	if p == nil {
		return LocalName(canonical)
	}
	if local, ok := p.WorkerOverrides[role][canonical]; ok && local != "" {
		return LocalName(local)
	}
	return LocalName(canonical)
}

// LocalNames says which interface each core uses for iface: per lists them by role, card is the name when they all
// agree. Both are "" where every core uses iface itself.
func (p *Platform) LocalNames(iface string) (card, per string) {
	if p == nil || iface == "" {
		return "", ""
	}
	names := map[string]string{}
	for role, m := range p.WorkerOverrides {
		if local := m[iface]; local != "" {
			names[role] = LocalName(local)
		}
	}
	if local := p.ResolveMgmt(""); iface == p.Mgmt {
		for role, own := range p.MgmtOverrides {
			names[role] = cmp.Or(LocalName(own), local)
		}
	}
	same := true
	var parts []string
	for _, role := range slices.Sorted(maps.Keys(names)) {
		same = same && (card == "" || card == names[role])
		card = names[role]
		parts = append(parts, role+": "+names[role])
	}
	if same && card == iface {
		return "", ""
	}
	if !same {
		card = ""
	}
	return card, strings.Join(parts, ", ")
}

// PerCore is LocalNames' per-core list, for templates.
func (p *Platform) PerCore(iface string) string {
	_, per := p.LocalNames(iface)
	return per
}

// ResolveMgmt returns the LOCAL management interface name for role.
func (p *Platform) ResolveMgmt(role string) string {
	if p == nil {
		return ""
	}
	if local := p.MgmtOverrides[role]; local != "" {
		return LocalName(local)
	}
	return LocalName(p.Mgmt)
}

// ScopeConfig defines a single scope (maps to a VLAN + VIP + DHCP
// service).
const (
	// DefaultScopeStartBatch is the default of ScopeStartBatch.
	DefaultScopeStartBatch = 10
	// ScopeStartAskFactor times the batch size is the number of scopes that still start together.
	ScopeStartAskFactor = 3
	maxScopeStartBatch  = 1000
)

// ParkedNote records when, by whom and from which file a parked scope was added.
type ParkedNote struct {
	At   int64  `json:"at"`
	By   string `json:"by,omitempty"`
	From string `json:"from,omitempty"`
}

type ScopeConfig struct {
	// Extra holds keys this version has no field for; they are written back
	// unchanged (see extra.go).
	Extra map[string]json.RawMessage `json:"-"`

	// ParkedNote says where a parked scope came from; it is dropped when the scope is enabled.
	ParkedNote *ParkedNote `json:"parked_note,omitempty"`

	Parent string `json:"parent"`            // worker interface (e.g. "ens19")
	VLANID int    `json:"vlan_id"`           // 802.1Q VLAN tag
	VIP    string `json:"vip"`               // virtual IP with prefix (e.g. "192.168.100.1/24")
	NodeIP string `json:"node_ip,omitempty"` // per-node base address on the VLAN (e.g. "192.168.100.22/24")
	// NodeIPOverrides is this scope's per-node node_ip override table, keyed
	// by role (core-1/core-2/core-3).
	NodeIPOverrides map[string]string `json:"node_ip_overrides,omitempty"`
	DHCPRange       [2]string         `json:"dhcp_range"` // [start, end]
	// Gateway is DHCP option 3 (router).
	Gateway string `json:"gateway"`
	// ClientDNSServer is the DNS server DHCP clients on this scope are told to
	// use (DHCP option 6).
	ClientDNSServer string `json:"client_dns_server,omitempty"`
	VRRPID          int    `json:"vrrp_id"`          // VRRP virtual router ID (unique per VLAN ID; see vrrpKey)
	PreferredWorker string `json:"preferred_worker"` // "core-1", "core-2", or "core-3"

	// VRRP timing.
	AdvertIntMS int `json:"advert_int_ms,omitempty"` // milliseconds
	VRRPVersion int `json:"vrrp_version,omitempty"`  // 2 (default) or 3

	VRRPUnicast *bool `json:"vrrp_unicast,omitempty"` // nil or true: unicast adverts; false: multicast

	// DHCPNoPing disables dnsmasq's default duplicate-address ARP-ping check
	// before offering a NEW (never-before-leased-to-this-client) address.
	DHCPNoPing bool `json:"dhcp_no_ping,omitempty"`

	// DHCPIoTDefaults bundles a set of IoT-friendly dnsmasq behaviors behind
	// ONE per-scope switch.
	DHCPIoTDefaults bool `json:"dhcp_iot_defaults,omitempty"`

	// DHCPBroadcast forces dnsmasq to send every DHCP reply for this scope as
	// a broadcast, never unicast.
	DHCPBroadcast *bool `json:"dhcp_broadcast,omitempty"`

	DHCPAuthoritative *bool `json:"dhcp_authoritative,omitempty"`

	// DHCPLeaseTime overrides the lease duration for this scope, in dnsmasq's
	// own duration syntax (e.g. "12h", "7d", "30m", or "infinite").
	DHCPLeaseTime string `json:"dhcp_lease_time,omitempty"`

	// Reservations are this scope's static DHCP reservations (dhcp-host
	// entries — a fixed MAC->IP mapping, with an optional DNS hostname).
	Reservations []Reservation `json:"reservations,omitempty"`
	// Shelved are reservations kept for later: nothing serves them. They sit with the scope they came from and can be copied to any scope.
	Shelved []Reservation `json:"shelved_reservations,omitempty"`

	// DNSRecords are this scope's custom static DNS records.
	DNSRecords []DNSRecord `json:"dns_records,omitempty"`

	// ProbeDisabled opts this ENTIRE scope out of external probe-host
	// checking.
	ProbeDisabled bool `json:"probe_disabled,omitempty"`

	// DNSMasqDisabled stops JUST this scope's DNS+DHCP serving while leaving
	// its VLAN interface and VRRP/VIP participation fully running.
	DNSMasqDisabled bool `json:"dnsmasq_disabled,omitempty"`

	// RebalanceApprovedAt is a Unix-seconds marker set by an explicit operator
	// action ("Rebalance to preferred now", cmd/dnshived-web).
	RebalanceApprovedAt int64 `json:"rebalance_approved_at,omitempty"`

	// Color is a purely cosmetic, operator-chosen tag for this scope.
	Color string `json:"color,omitempty"`

	DHCPOptions []string `json:"dhcp_options,omitempty"`

	// DHCPLocalServer lets the relay answer this scope itself instead of forwarding to dnsmasq.
	DHCPLocalServer bool `json:"dhcp_local_server,omitempty"`

	ContentLinks map[string]ContentLink `json:"content_links,omitempty"`
}

// ContentLink names the live source (a cmd/dnshived-web Template or
// OptionSet) one of a ScopeConfig's own content fields currently mirrors.
type ContentLink struct {
	Kind     string `json:"kind"`
	SourceID string `json:"source_id"`
}

// Reservation is one static DHCP reservation (dnsmasq's own dhcp-host
// directive).
type Reservation struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	// ClientID is the DHCP client identifier (option 61) as hex bytes; the reservation then matches MAC and identifier.
	ClientID string `json:"client_id,omitempty"`
	// Names are extra DNS names for the reservation's address.
	Names []string `json:"names,omitempty"`
	// ID names the reservation independent of its MAC address, which can change (a replaced NIC, a randomised
	// address). New reservations get one; older ones have none and are identified by their MAC.
	ID string `json:"id,omitempty"`
	// LeaseTime overrides the scope's lease time for this client, in dnsmasq syntax or "infinite".
	LeaseTime string `json:"lease_time,omitempty"`
	// Description is a free note about the client (owner, place, purpose); it has no effect on DHCP or DNS.
	Description string `json:"description,omitempty"`
}

var reservationIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// NewReservationID returns a random reservation id.
func NewReservationID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "r-" + hex.EncodeToString(b)
}

// ReservationKey identifies a reservation of a scope: its id when it has one, otherwise its MAC address.
func ReservationKey(r Reservation) string {
	if r.ID != "" {
		return "id:" + r.ID
	}
	return r.MAC
}

// MaxReservationNames bounds the extra names of one reservation.
const MaxReservationNames = 8

// MaxReservationDescription bounds a reservation description in characters.
const MaxReservationDescription = 200

// MaxShelfEntries bounds the reservation shelf.
const MaxShelfEntries = 20000

// DNSNames lists every name that resolves to the reservation's address.
func (r Reservation) DNSNames() []string {
	out := make([]string, 0, 1+len(r.Names))
	if r.Hostname != "" {
		out = append(out, r.Hostname)
	}
	return append(out, r.Names...)
}

// DNSRecord is one custom static DNS record for a scope.
type DNSRecord struct {
	Name string `json:"name"` // fully-qualified, e.g. "dante._sub._dns-sd._udp.office.lan."
	Type string `json:"type"`

	// Value holds the record data for A/AAAA/CNAME/TXT/PTR/CAA (an address, a
	// target name, free text, a reverse-lookup target name, or the CAA value,
	// respectively).
	Value string `json:"value,omitempty"`

	// SRV fields (RFC 2782): the service instance's target host and port, plus
	// its priority/weight for clients choosing among several.
	Target   string `json:"target,omitempty"`
	Port     int    `json:"port,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`

	// NAPTR-only fields (RFC 3403).
	NAPTROrder   int    `json:"naptr_order,omitempty"`
	NAPTRFlags   string `json:"naptr_flags,omitempty"`
	NAPTRService string `json:"naptr_service,omitempty"`
	NAPTRRegexp  string `json:"naptr_regexp,omitempty"`

	// CAA-only fields (RFC 6844): Value above holds the CAA value itself (e.g.
	// a CA's domain name for an "issue" tag).
	CAAFlags int    `json:"caa_flags,omitempty"`
	CAATag   string `json:"caa_tag,omitempty"`

	// RAW is dnsmasq's own escape hatch (--dns-rr) for any record type with no
	// dedicated directive.
	RRType    int    `json:"rr_type,omitempty"`
	RRDataHex string `json:"rr_data_hex,omitempty"`

	// ProbeDisabled opts this one record out of an external probe host's
	// default check set, without removing it from the rendered dnsmasq config.
	ProbeDisabled bool `json:"probe_disabled,omitempty"`

	// TTL (seconds), 0 = dnsmasq's own default (--local-ttl, or zero).
	TTL int `json:"ttl,omitempty"`
}

// LocalDomain is one named local DNS zone (e.g. "foo.lan") holding a real
// host+domain split entry list.
type LocalDomain struct {
	// Name is the domain itself, e.g. "foo.lan" — no trailing dot (one is
	// added at render/FQDN time, matching every other DNSRecord.Name in this
	// codebase).
	Name string `json:"name"`

	// TTL (seconds) is this domain's own default.
	TTL int `json:"ttl,omitempty"`

	Records []LocalDomainHost `json:"records,omitempty"`

	// ForkedFrom names the domain this one was forked from, or "" for an
	// independent (original, or unlinked) domain.
	ForkedFrom string `json:"forked_from,omitempty"`
}

// LocalDomainHost is one record under a LocalDomain.
type LocalDomainHost struct {
	Host string `json:"host,omitempty"`
	Type string `json:"type"`

	Value string `json:"value,omitempty"`

	Target   string `json:"target,omitempty"`
	Port     int    `json:"port,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`

	NAPTROrder   int    `json:"naptr_order,omitempty"`
	NAPTRFlags   string `json:"naptr_flags,omitempty"`
	NAPTRService string `json:"naptr_service,omitempty"`
	NAPTRRegexp  string `json:"naptr_regexp,omitempty"`

	CAAFlags int    `json:"caa_flags,omitempty"`
	CAATag   string `json:"caa_tag,omitempty"`

	RRType    int    `json:"rr_type,omitempty"`
	RRDataHex string `json:"rr_data_hex,omitempty"`

	TTL int `json:"ttl,omitempty"`

	ProbeDisabled bool `json:"probe_disabled,omitempty"`
	// Disabled keeps the record in the domain without answering it. It still counts for duplicate and CNAME checks.
	Disabled bool `json:"disabled,omitempty"`
}

// fqdn joins a LocalDomainHost's own bare Host label with the owning
// domain's Name into a real, trailing-dot-terminated FQDN.
func (d LocalDomain) fqdn(host string) string {
	domain := strings.TrimSuffix(d.Name, ".") + "."
	host = strings.TrimSpace(host)
	if host == "" || host == "@" {
		return domain
	}
	return strings.TrimSuffix(host, ".") + "." + domain
}

// ExpandedRecords resolves every host under this domain into a real,
// fully-qualified DNSRecord.
func (d LocalDomain) ExpandedRecords() []DNSRecord {
	records := make([]DNSRecord, 0, len(d.Records))
	for i := range d.Records {
		records = append(records, d.ExpandedRecord(i))
	}
	return records
}

// ExpandedRecord resolves the i-th host of this domain the way ExpandedRecords does, without building the others.
func (d LocalDomain) ExpandedRecord(i int) DNSRecord {
	h := &d.Records[i]
	ttl := h.TTL
	if ttl == 0 {
		ttl = d.TTL
	}
	return DNSRecord{
		Name:          d.fqdn(h.Host),
		Type:          h.Type,
		Value:         h.Value,
		Target:        h.Target,
		Port:          h.Port,
		Priority:      h.Priority,
		Weight:        h.Weight,
		NAPTROrder:    h.NAPTROrder,
		NAPTRFlags:    h.NAPTRFlags,
		NAPTRService:  h.NAPTRService,
		NAPTRRegexp:   h.NAPTRRegexp,
		CAAFlags:      h.CAAFlags,
		CAATag:        h.CAATag,
		RRType:        h.RRType,
		RRDataHex:     h.RRDataHex,
		TTL:           ttl,
		ProbeDisabled: h.ProbeDisabled,
	}
}

func PropagateForkedDomains(domains []LocalDomain, changedName string) []LocalDomain {
	byName := make(map[string]LocalDomain, len(domains))
	for _, d := range domains {
		byName[d.Name] = d
	}
	var resolve func(name string) (LocalDomain, bool)
	resolve = func(name string) (LocalDomain, bool) {
		d, ok := byName[name]
		return d, ok
	}
	for pass := 0; pass < len(domains)+1; pass++ {
		for name, d := range byName {
			if d.ForkedFrom == "" {
				continue
			}
			parent, ok := resolve(d.ForkedFrom)
			if !ok {
				continue
			}
			d.TTL = parent.TTL
			d.Records = append([]LocalDomainHost(nil), parent.Records...)
			byName[name] = d
		}
	}
	out := make([]LocalDomain, len(domains))
	for i, d := range domains {
		out[i] = byName[d.Name]
	}
	return out
}

// ExpandedLocalDomainRecords is every record to be answered: the enabled records of every domain, in order.
func ExpandedLocalDomainRecords(domains []LocalDomain) []DNSRecord {
	return localDomainRecords(domains, false)
}

// DisabledLocalDomainRecords is every record that is configured but must not be answered.
func DisabledLocalDomainRecords(domains []LocalDomain) []DNSRecord {
	return localDomainRecords(domains, true)
}

func localDomainRecords(domains []LocalDomain, disabled bool) []DNSRecord {
	var records []DNSRecord
	for _, d := range domains {
		for i := range d.Records {
			if d.Records[i].Disabled == disabled {
				records = append(records, d.ExpandedRecord(i))
			}
		}
	}
	return records
}

// DNSCheck is one generic (name, record type) DNS query.
type DNSCheck struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// DefaultDNSCheckName/Type is the built-in check when
// Cluster.DefaultDNSChecks is unset.
const (
	DefaultDNSCheckName = "claude.ai."
	DefaultDNSCheckType = "A"
)

// EffectiveDefaultDNSChecks returns c.DefaultDNSChecks, or the built-in
// default when unset.
func (c *Cluster) EffectiveDefaultDNSChecks() []DNSCheck {
	if len(c.DefaultDNSChecks) > 0 {
		return c.DefaultDNSChecks
	}
	return []DNSCheck{{Name: DefaultDNSCheckName, Type: DefaultDNSCheckType}}
}

// validDNSRecordTypes is shared by DNSRecord and DNSCheck validation.
var validDNSRecordTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "TXT": true, "SRV": true, "PTR": true,
	"MX": true, "NAPTR": true, "CAA": true, "RAW": true,
}

const dnsRecordTypesList = "A, AAAA, CNAME, TXT, SRV, PTR, MX, NAPTR, CAA, RAW"

func validateDNSRecords(records []DNSRecord, errPrefix string) error {
	for i, rec := range records {
		if rec.Name == "" {
			return fmt.Errorf("%s: dns_records[%d]: name is required", errPrefix, i)
		}
		if !validDNSRecordTypes[rec.Type] {
			return fmt.Errorf("%s: dns_records[%d]: type must be one of %s (got %q)", errPrefix, i, dnsRecordTypesList, rec.Type)
		}
		if containsLineBreak(rec.Name) || strings.Contains(rec.Name, ",") {
			return fmt.Errorf("%s: dns_records[%d]: name must not contain a newline or comma", errPrefix, i)
		}

		switch rec.Type {
		case "A", "AAAA":
			if rec.Value == "" {
				return fmt.Errorf("%s: dns_records[%d]: %s records require value", errPrefix, i, rec.Type)
			}
			if net.ParseIP(rec.Value) == nil {
				return fmt.Errorf("%s: dns_records[%d]: %s record value %q is not a valid IP address", errPrefix, i, rec.Type, rec.Value)
			}
		case "CNAME", "PTR":
			if rec.Value == "" {
				return fmt.Errorf("%s: dns_records[%d]: %s records require value", errPrefix, i, rec.Type)
			}
			if containsLineBreak(rec.Value) || strings.Contains(rec.Value, ",") {
				return fmt.Errorf("%s: dns_records[%d]: %s value must not contain a newline or comma", errPrefix, i, rec.Type)
			}
		case "TXT":
			if rec.Value == "" {
				return fmt.Errorf("%s: dns_records[%d]: TXT records require value", errPrefix, i)
			}
			// Only the line-break injection vector is rejected.
			if containsLineBreak(rec.Value) {
				return fmt.Errorf("%s: dns_records[%d]: TXT value must not contain a newline", errPrefix, i)
			}
		case "SRV":
			if rec.Target == "" || rec.Port == 0 {
				return fmt.Errorf("%s: dns_records[%d]: SRV records require target and port", errPrefix, i)
			}
			if containsLineBreak(rec.Target) || strings.Contains(rec.Target, ",") {
				return fmt.Errorf("%s: dns_records[%d]: target must not contain a newline or comma", errPrefix, i)
			}
		case "MX":
			if rec.Target == "" {
				return fmt.Errorf("%s: dns_records[%d]: MX records require target", errPrefix, i)
			}
			if containsLineBreak(rec.Target) || strings.Contains(rec.Target, ",") {
				return fmt.Errorf("%s: dns_records[%d]: target must not contain a newline or comma", errPrefix, i)
			}
		case "NAPTR":
			if rec.Target == "" {
				return fmt.Errorf("%s: dns_records[%d]: NAPTR records require target (replacement)", errPrefix, i)
			}
			for _, field := range []struct{ label, value string }{
				{"target", rec.Target}, {"naptr_flags", rec.NAPTRFlags},
				{"naptr_service", rec.NAPTRService}, {"naptr_regexp", rec.NAPTRRegexp},
			} {
				if containsLineBreak(field.value) || strings.Contains(field.value, ",") {
					return fmt.Errorf("%s: dns_records[%d]: %s must not contain a newline or comma", errPrefix, i, field.label)
				}
			}
		case "CAA":
			if rec.CAATag == "" || rec.Value == "" {
				return fmt.Errorf("%s: dns_records[%d]: CAA records require caa_tag and value", errPrefix, i)
			}
			if containsLineBreak(rec.CAATag) || strings.Contains(rec.CAATag, ",") {
				return fmt.Errorf("%s: dns_records[%d]: caa_tag must not contain a newline or comma", errPrefix, i)
			}
			if containsLineBreak(rec.Value) || strings.Contains(rec.Value, ",") {
				return fmt.Errorf("%s: dns_records[%d]: CAA value must not contain a newline or comma", errPrefix, i)
			}
		case "RAW":
			if rec.RRType <= 0 {
				return fmt.Errorf("%s: dns_records[%d]: RAW records require a positive rr_type", errPrefix, i)
			}
			if rec.RRDataHex != "" {
				if _, err := hex.DecodeString(rec.RRDataHex); err != nil {
					return fmt.Errorf("%s: dns_records[%d]: rr_data_hex is not valid hex: %v", errPrefix, i, err)
				}
			}
		}
	}
	return nil
}

// validateLocalDomains checks Cluster.LocalDomains.
func validateLocalDomains(domains []LocalDomain) error {
	seen := make(map[string]bool, len(domains))
	for i, d := range domains {
		if d.Name == "" {
			return fmt.Errorf("local_domains[%d]: name is required", i)
		}
		if !domainNamePattern.MatchString(d.Name) {
			return fmt.Errorf("local_domains[%d]: name %q is not a valid domain name", i, d.Name)
		}
		key := strings.ToLower(d.Name)
		if seen[key] {
			return fmt.Errorf("local_domains[%d]: domain %q is configured more than once", i, d.Name)
		}
		seen[key] = true
		if d.TTL < 0 {
			return fmt.Errorf("local_domains[%d] (%s): ttl must not be negative", i, d.Name)
		}
		for j, h := range d.Records {
			if h.TTL < 0 {
				return fmt.Errorf("local_domains[%d] (%s): records[%d]: ttl must not be negative", i, d.Name, j)
			}
		}
		if err := validateDNSRecords(d.ExpandedRecords(), fmt.Sprintf("local domain %q", d.Name)); err != nil {
			return err
		}
	}
	return nil
}

var reservationClientIDRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){0,31}$`)

var reservationHostnameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]*$`)

// validateReservations checks one scope's static DHCP reservations —
// same per-scope hard-Error convention as validateDNSRecords/
// ValidateDHCPOptions above.
func validateReservations(reservations []Reservation, errPrefix string) error {
	seen := make(map[string]bool, len(reservations))
	owner := make(map[string]int, len(reservations))
	seenID := make(map[string]bool)
	hostOwner := make(map[string]int, len(reservations))
	for i, res := range reservations {
		if res.Hostname != "" {
			hostOwner[strings.ToLower(res.Hostname)] = i
		}
	}
	for i, res := range reservations {
		if _, err := net.ParseMAC(res.MAC); err != nil {
			return fmt.Errorf("%s: reservations[%d]: mac %q is not a valid MAC address", errPrefix, i, res.MAC)
		}
		if net.ParseIP(res.IP) == nil {
			return fmt.Errorf("%s: reservations[%d]: ip %q is not a valid IP address", errPrefix, i, res.IP)
		}
		if !reservationHostnameRe.MatchString(res.Hostname) {
			return fmt.Errorf("%s: reservations[%d]: hostname %q must contain only letters, digits, dot, hyphen, underscore", errPrefix, i, res.Hostname)
		}
		if res.ClientID != "" && !reservationClientIDRe.MatchString(res.ClientID) {
			return fmt.Errorf("%s: reservations[%d]: client_id %q must be up to 32 lowercase hex bytes like 01:aa:bb", errPrefix, i, res.ClientID)
		}
		if res.LeaseTime != "" && res.LeaseTime != "infinite" && !dhcpLeaseTimePattern.MatchString(res.LeaseTime) {
			return fmt.Errorf("%s: reservations[%d]: lease_time %q is not a valid duration (a number optionally suffixed with s/m/h/d, or \"infinite\")", errPrefix, i, res.LeaseTime)
		}
		if utf8.RuneCountInString(res.Description) > MaxReservationDescription || strings.ContainsFunc(res.Description, unicode.IsControl) {
			return fmt.Errorf("%s: reservations[%d]: description must be at most %d characters without control characters", errPrefix, i, MaxReservationDescription)
		}
		if res.ID != "" && !reservationIDRe.MatchString(res.ID) {
			return fmt.Errorf("%s: reservations[%d]: id %q must be 1 to 40 lowercase letters, digits or hyphens", errPrefix, i, res.ID)
		}
		if res.ID != "" {
			if seenID[res.ID] {
				return fmt.Errorf("%s: reservations[%d]: id %q is used by an earlier reservation", errPrefix, i, res.ID)
			}
			seenID[res.ID] = true
		}
		if len(res.Names) > MaxReservationNames {
			return fmt.Errorf("%s: reservations[%d]: %d extra names, at most %d", errPrefix, i, len(res.Names), MaxReservationNames)
		}
		for _, n := range res.Names {
			if n == "" || len(n) > 253 || !reservationHostnameRe.MatchString(n) {
				return fmt.Errorf("%s: reservations[%d]: extra name %q must be 1 to 253 letters, digits, dot, hyphen or underscore", errPrefix, i, n)
			}
		}
		for _, n := range res.Names {
			key := strings.ToLower(n)
			if strings.EqualFold(n, res.Hostname) {
				return fmt.Errorf("%s: reservations[%d]: the extra name %q is the host name already", errPrefix, i, n)
			}
			if j, dup := owner[key]; dup && j != i {
				return fmt.Errorf("%s: reservations[%d]: the extra name %q is already used by reservations[%d]", errPrefix, i, n, j)
			} else if dup {
				return fmt.Errorf("%s: reservations[%d]: the extra name %q is listed twice", errPrefix, i, n)
			}
			if j, ok := hostOwner[key]; ok && j != i {
				return fmt.Errorf("%s: reservations[%d]: the extra name %q is the host name of reservations[%d]", errPrefix, i, n, j)
			}
			owner[key] = i
		}
		if seen[res.MAC] {
			return fmt.Errorf("%s: reservations[%d]: mac %q already reserved earlier in this scope", errPrefix, i, res.MAC)
		}
		seen[res.MAC] = true
	}
	return nil
}

// coreAddressReservedConflicts are loopback aliases already claimed by
// something else on a real deployment of this project.
var coreAddressReservedConflicts = map[string]bool{
	"127.0.0.1":  true,
	"127.0.0.53": true,
	"127.0.0.54": true,
}

func validateCoreAddress(field, value string) string {
	if value == "" {
		return ""
	}
	ip := net.ParseIP(value).To4()
	if ip == nil {
		return fmt.Sprintf("%s %q is not a valid IPv4 address", field, value)
	}
	if ip[0] != 127 {
		return fmt.Sprintf("%s %q must be a loopback address (127.0.0.0/8) — this instance only ever binds locally", field, value)
	}
	if coreAddressReservedConflicts[value] {
		return fmt.Sprintf("%s %q is already reserved by another well-known local service (systemd-resolved or the loopback default) — pick a different loopback alias", field, value)
	}
	return ""
}

// containsLineBreak reports whether s could terminate a dnsmasq config
// line early and start a new, attacker/typo-controlled directive.
func containsLineBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func ValidateDHCPOptions(opts []string, errPrefix string) error {
	for i, opt := range opts {
		if containsLineBreak(opt) {
			return fmt.Errorf("%s: dhcp_options[%d]: must not contain a newline", errPrefix, i)
		}
	}
	return nil
}

// dhcpOptionOverridesClientDNS reports whether opts contains a raw dnsmasq
// dhcp-option value that overrides DHCP option 6.
func dhcpOptionOverridesClientDNS(opts []string) bool {
	for _, o := range opts {
		lower := strings.ToLower(strings.TrimSpace(o))
		if strings.HasPrefix(lower, "6,") ||
			strings.HasPrefix(lower, "option:dns-server,") ||
			strings.HasPrefix(lower, "option6:dns-server,") {
			return true
		}
	}
	return false
}

// Cluster is the static configuration.
type Cluster struct {
	// Extra holds keys this version has no field for; they are written back
	// unchanged (see extra.go).
	Extra map[string]json.RawMessage `json:"-"`

	SchemaVersion int `json:"schema_version,omitempty"`

	// ConfigRevision counts committed changes of the cluster-wide settings; the
	// two fields after it say when and from which node the last one came. They
	// are not part of ConfigDocumentHash.
	ConfigRevision       int64  `json:"config_revision,omitempty"`
	ConfigRevisionAt     string `json:"config_revision_at,omitempty"`
	ConfigRevisionOrigin string `json:"config_revision_origin,omitempty"`

	// MembershipEpoch rises when an operator declares this node the only member
	// (dnshived --force-standalone). A node that sees a peer with a higher epoch
	// was removed while it was away and is held until it is re-adopted.
	MembershipEpoch int64 `json:"membership_epoch,omitempty"`

	// OutageRulesActive latches once every configured core was seen running a
	// version that enforces the outage rules; it stays set while peers are away.
	OutageRulesActive bool `json:"outage_rules_active,omitempty"`

	// AccessListActive latches once every configured core was seen running a
	// version that enforces the access list; until then the list is stored but
	// not handed to the relays or the web interface.
	AccessListActive bool `json:"access_list_active,omitempty"`

	// OwnServers serves DHCP and DNS without dnsmasq: every scope uses the relays' own DHCP server and the DNS
	// relay answers and forwards itself.
	OwnServers bool `json:"own_servers,omitempty"`

	// KeepDnsmasq: an operator switched own_servers off again, so it is not switched on automatically.
	KeepDnsmasq bool `json:"keep_dnsmasq,omitempty"`

	// AccessAlwaysFrom is set by the agent when it renders a relay config from a partial cluster copy: it replaces
	// the list AccessAlways would derive. It is never stored.
	AccessAlwaysFrom []string `json:"-"`

	ClusterID   string   `json:"cluster_id"`
	NodeID      string   `json:"node_id"`
	Role        string   `json:"role"`
	ControlAddr string   `json:"control_addr"`
	BindAddr    string   `json:"bind_addr"`
	DataDir     string   `json:"data_dir"`
	PSK         string   `json:"psk,omitempty"`
	Peers       []string `json:"peers"`

	TrustedHosts []string `json:"trusted_hosts,omitempty"`

	// ReachTargets are the external addresses (1, 3 or 5) a core pings to tell "every peer is dead" from "this core
	// is cut off" before it serves alone. Empty means the default gateway alone.
	ReachTargets []string `json:"reach_targets,omitempty"`

	// LegacyDryRun is set by Load when the file still carries the removed
	// dry_run key; Save never writes it back.
	LegacyDryRun bool `json:"-"`

	// TLS configuration.
	TLSCert string `json:"tls_cert,omitempty"` // path to PEM certificate
	TLSKey  string `json:"tls_key,omitempty"`  // path to PEM private key

	// API authentication.
	APITokens []APIToken `json:"api_tokens,omitempty"`

	LogLevel string `json:"log_level,omitempty"`

	// Privilege separation.
	HelperSocket string `json:"helper_socket,omitempty"`

	// Platform describes physical interfaces.
	Platform *Platform `json:"platform,omitempty"`

	// Scopes defines the VLAN/DHCP/VIP scopes this cluster manages.
	Scopes map[string]ScopeConfig `json:"scopes,omitempty"`

	// ParkedScopes are scopes kept in the configuration that nothing builds or serves
	// until they are enabled (moved to Scopes). Versions without the field ignore it.
	ParkedScopes map[string]ScopeConfig `json:"parked_scopes,omitempty"`

	// ReservationShelf holds reservations kept for later: nothing serves them. They belong to no scope and can be copied to any.
	ReservationShelf []Reservation `json:"reservation_shelf,omitempty"`

	// ProbeIntervalMS is how often the observer probes peers, in milliseconds.
	ProbeIntervalMS int `json:"probe_interval_ms,omitempty"`

	MgmtVIP *MgmtVIPConfig `json:"mgmt_vip,omitempty"`

	CoreDNSAddress  string `json:"core_dns_address,omitempty"`
	CoreDHCPAddress string `json:"core_dhcp_address,omitempty"`

	CoreDNSQueryLogging bool `json:"core_dns_query_logging,omitempty"`

	// DNSRebindProtection keeps a resolver's answers with private addresses from clients, except for names below
	// DNSRebindAllow and below domains with a server of their own.
	DNSRebindProtection bool     `json:"dns_rebind_protection,omitempty"`
	DNSRebindAllow      []string `json:"dns_rebind_allow,omitempty"`

	// DNSRelayCacheSize/DNSRelayCacheMaxBytes are cluster-managed overrides
	// for the standalone dnshived-dnsrelay binary's own
	// cache_size/cache_max_bytes fields.
	DNSRelayCacheSize     int `json:"dnsrelay_cache_size,omitempty"`
	DNSRelayCacheMaxBytes int `json:"dnsrelay_cache_max_bytes,omitempty"`

	// ScopeStartBatch is how many scopes start together after one change enables many; 0 is the default.
	ScopeStartBatch int `json:"scope_start_batch,omitempty"`

	SanityCheckDisabled bool `json:"sanity_check_disabled,omitempty"`

	DefaultDNSChecks []DNSCheck `json:"default_dns_checks,omitempty"`

	// GlobalDNSRecords are DNS records
	// rendered into EVERY scope's own dnsmasq instance in addition to that
	// scope's own DNSRecords.
	GlobalDNSRecords []DNSRecord `json:"global_dns_records,omitempty"`

	LocalDomains []LocalDomain `json:"local_domains,omitempty"`

	// Access is the list of who the cluster serves (see internal/access). Nil
	// means everyone is served, as before the list existed.
	Access *access.Config `json:"access,omitempty"`

	ScopeDefaults *ScopeDefaults `json:"scope_defaults,omitempty"`

	DefaultDHCPOptions []string `json:"default_dhcp_options,omitempty"`

	BackupEnabled        bool   `json:"backup_enabled,omitempty"`
	BackupIntervalHours  int    `json:"backup_interval_hours,omitempty"`  // 0 with BackupEnabled true resolves to 24
	BackupRetentionCount int    `json:"backup_retention_count,omitempty"` // 0 with BackupEnabled true resolves to 14
	BackupPassword       string `json:"backup_password,omitempty"`

	BackupReplicateToPeers bool `json:"backup_replicate_to_peers,omitempty"`
}

// ScopeDefaults holds cluster-wide suggested defaults for creating a new
// scope.
type ScopeDefaults struct {
	GatewaySuffix   string `json:"gateway_suffix,omitempty"`
	VIPSuffix       string `json:"vip_suffix,omitempty"`
	DHCPStartSuffix string `json:"dhcp_start_suffix,omitempty"`
	DHCPEndSuffix   string `json:"dhcp_end_suffix,omitempty"`
	// NodeIPSuffixes replaces a would-be single NodeIPSuffix.
	NodeIPSuffixes map[string]string `json:"node_ip_suffixes,omitempty"`
	Upstream       []string          `json:"upstream,omitempty"`
	// AdvertIntMS/VRRPVersion pre-fill a new scope's own VRRP tuning fields.
	AdvertIntMS int `json:"advert_int_ms,omitempty"`
	VRRPVersion int `json:"vrrp_version,omitempty"`
	// VRRPUnicast is the cluster-wide default for vrrp_unicast; a scope's own setting wins.
	VRRPUnicast *bool `json:"vrrp_unicast,omitempty"`
}

// MgmtVIPConfig defines the management-plane VIP.
type MgmtVIPConfig struct {
	VIP    string `json:"vip"`     // virtual IP with prefix (e.g. "192.0.2.100/24")
	VRRPID int    `json:"vrrp_id"` // VRRP virtual router ID — must not collide with any scope's vrrp_id
}

// DefaultProbeInterval is the observer probe cadence when ProbeIntervalMS
// is unset.
const DefaultProbeInterval = 5 * time.Second

// ProbeInterval resolves the configured probe interval, falling back to
// DefaultProbeInterval when unset.
func (c *Cluster) ProbeInterval() time.Duration {
	if c.ProbeIntervalMS <= 0 {
		return DefaultProbeInterval
	}
	return time.Duration(c.ProbeIntervalMS) * time.Millisecond
}

// APIToken defines a named bearer token for API access.
type APIToken struct {
	Name    string `json:"name"`
	Token   string `json:"token"`
	Role    string `json:"role"`              // "readonly", "admin", or "probe"
	Expires string `json:"expires,omitempty"` // RFC3339 timestamp, empty = never expires
}

// TLSEnabled returns true if both cert and key paths are configured.
func (c *Cluster) TLSEnabled() bool {
	return c.TLSCert != "" && c.TLSKey != ""
}

// EffectiveLogLevel returns the configured log level or "auto" as default.
func (c *Cluster) EffectiveLogLevel() string {
	if c.LogLevel == "" {
		return "auto"
	}
	return c.LogLevel
}

// ScopesHash returns a short, deterministic fingerprint of the scopes map.
func (c *Cluster) ScopesHash() string {
	normalized := make(map[string]ScopeConfig, len(c.Scopes))
	for name, sc := range c.Scopes {
		sc.NodeIP = ""
		normalized[name] = sc
	}
	data, err := json.Marshal(normalized)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:12]
}

// maxConfigRevision bounds a revision received from another instance.
const maxConfigRevision = 1 << 53

// StampRevision records a committed change. A revision supplied by the
// committing side is used when it is higher than the current one; otherwise
// (older callers, a stale value) the revision becomes current+1, so it never
// goes down.
func (c *Cluster) StampRevision(rev int64, at, origin string, now func() time.Time) {
	next := c.ConfigRevision + 1
	if rev > next && rev <= maxConfigRevision {
		next = rev
	}
	if rev == next && len(at) <= 128 && len(origin) <= 128 && at != "" {
		c.ConfigRevisionAt, c.ConfigRevisionOrigin = at, origin
	} else {
		c.ConfigRevisionAt, c.ConfigRevisionOrigin = now().UTC().Format(time.RFC3339), origin
		if len(c.ConfigRevisionOrigin) > 128 {
			c.ConfigRevisionOrigin = ""
		}
	}
	c.ConfigRevision = next
}

// documentV1 is the set of fields the original content hash covers. Its field
// order and tags are part of the hash: do not change them.
type documentV1 struct {
	PSK                   string                 `json:"psk"`
	TrustedHosts          []string               `json:"trusted_hosts"`
	TLSCert               string                 `json:"tls_cert"`
	TLSKey                string                 `json:"tls_key"`
	APITokens             []APIToken             `json:"api_tokens"`
	LogLevel              string                 `json:"log_level"`
	HelperSocket          string                 `json:"helper_socket"`
	Platform              *Platform              `json:"platform"`
	Scopes                map[string]ScopeConfig `json:"scopes"`
	ProbeIntervalMS       int                    `json:"probe_interval_ms"`
	MgmtVIP               *MgmtVIPConfig         `json:"mgmt_vip"`
	DefaultDNSChecks      []DNSCheck             `json:"default_dns_checks"`
	GlobalDNSRecords      []DNSRecord            `json:"global_dns_records"`
	LocalDomains          []LocalDomain          `json:"local_domains"`
	ScopeDefaults         *ScopeDefaults         `json:"scope_defaults"`
	DefaultDHCPOptions    []string               `json:"default_dhcp_options"`
	CoreDNSAddress        string                 `json:"core_dns_address"`
	CoreDHCPAddress       string                 `json:"core_dhcp_address"`
	CoreDNSQueryLogging   bool                   `json:"core_dns_query_logging"`
	DNSRelayCacheSize     int                    `json:"dnsrelay_cache_size"`
	DNSRelayCacheMaxBytes int                    `json:"dnsrelay_cache_max_bytes"`
}

// documentV2Extra are the settings a commit pushes that documentV1 leaves out.
type documentV2Extra struct {
	SanityCheckDisabled    bool   `json:"sanity_check_disabled"`
	BackupEnabled          bool   `json:"backup_enabled"`
	BackupIntervalHours    int    `json:"backup_interval_hours"`
	BackupRetentionCount   int    `json:"backup_retention_count"`
	BackupPassword         string `json:"backup_password"`
	BackupReplicateToPeers bool   `json:"backup_replicate_to_peers"`

	// Access is left out of the hash while there is no list, so a cluster without one keeps its hash.
	Access *access.Config `json:"access,omitempty"`

	// ParkedScopes is left out while there are none, so a cluster without any keeps its hash.
	ParkedScopes map[string]ScopeConfig `json:"parked_scopes,omitempty"`

	// ReservationShelf is left out while it is empty, so a cluster without one keeps its hash.
	ReservationShelf []Reservation `json:"reservation_shelf,omitempty"`

	// ScopeStartBatch is left out while it is the default.
	ScopeStartBatch int `json:"scope_start_batch,omitempty"`

	// ReachTargets is left out while there are none, so a cluster without a list keeps its hash.
	ReachTargets []string `json:"reach_targets,omitempty"`

	// OwnServers and KeepDnsmasq are left out while off.
	OwnServers  bool `json:"own_servers,omitempty"`
	KeepDnsmasq bool `json:"keep_dnsmasq,omitempty"`

	// The rebinding protection is left out while off and without domains.
	DNSRebindProtection bool     `json:"dns_rebind_protection,omitempty"`
	DNSRebindAllow      []string `json:"dns_rebind_allow,omitempty"`
}

// ConfigDocumentHash returns a stable, truncated SHA-256 digest over every
// field a coordination-plane config push actually distributes.
// OwnDHCP says whether the relays' own server answers the scope.
func (c Cluster) OwnDHCP(sc ScopeConfig) bool { return c.OwnServers || sc.DHCPLocalServer }

func (c *Cluster) documentJSON() ([]byte, error) {
	normalizedScopes := make(map[string]ScopeConfig, len(c.Scopes))
	for name, sc := range c.Scopes {
		sc.NodeIP = ""
		normalizedScopes[name] = sc
	}
	doc := documentV1{
		PSK: c.PSK, TrustedHosts: c.TrustedHosts,
		TLSCert: c.TLSCert, TLSKey: c.TLSKey, APITokens: c.APITokens,
		LogLevel: c.LogLevel, HelperSocket: c.HelperSocket, Platform: c.Platform,
		Scopes: normalizedScopes, ProbeIntervalMS: c.ProbeIntervalMS, MgmtVIP: c.MgmtVIP,
		DefaultDNSChecks: c.DefaultDNSChecks, GlobalDNSRecords: c.GlobalDNSRecords,
		LocalDomains:  c.LocalDomains,
		ScopeDefaults: c.ScopeDefaults, DefaultDHCPOptions: c.DefaultDHCPOptions,
		CoreDNSAddress: c.CoreDNSAddress, CoreDHCPAddress: c.CoreDHCPAddress,
		CoreDNSQueryLogging:   c.CoreDNSQueryLogging,
		DNSRelayCacheSize:     c.DNSRelayCacheSize,
		DNSRelayCacheMaxBytes: c.DNSRelayCacheMaxBytes,
	}
	return json.Marshal(doc)
}

func shortHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:12]
}

// ConfigDocumentHash returns a stable, truncated SHA-256 digest over the
// fields in documentV1. It never changes meaning, so nodes of different
// versions compare equal when their content is.
func (c *Cluster) ConfigDocumentHash() string {
	data, err := c.documentJSON()
	if err != nil {
		return ""
	}
	return shortHash(data)
}

// ConfigDocumentHashV2 is ConfigDocumentHash plus the sanity-check and backup
// settings, which a commit also distributes. Consistency checks use it when
// every node reports one.
func (c *Cluster) ConfigDocumentHashV2() string {
	_, v2 := c.ConfigDocumentHashes()
	return v2
}

// ConfigDocumentHashes returns both hashes from one marshalling of the document.
func (c *Cluster) ConfigDocumentHashes() (v1, v2 string) {
	data, err := c.documentJSON()
	if err != nil {
		return "", ""
	}
	v1 = shortHash(data)
	extra, err := json.Marshal(c.v2Extra())
	if err != nil {
		return v1, ""
	}
	return v1, shortHash(append(data, extra...))
}

// HashedKeys returns the JSON keys the two hashes cover: v1 is the original
// set, v2 adds to it.
func HashedKeys() (v1, v2 []string) {
	keys := func(v any) []string {
		t := reflect.TypeOf(v)
		out := make([]string, 0, t.NumField())
		for i := 0; i < t.NumField(); i++ {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			out = append(out, name)
		}
		return out
	}
	v1 = keys(documentV1{})
	return v1, append(append([]string(nil), v1...), keys(documentV2Extra{})...)
}

// ScopeNames returns the scope names sorted for deterministic iteration.
func (c *Cluster) ScopeNames() []string {
	names := make([]string, 0, len(c.Scopes))
	for name := range c.Scopes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// IoTScopeNames returns the sorted names of every scope with
// DHCPIoTDefaults set.
func (c *Cluster) IoTScopeNames() []string {
	var names []string
	for name, sc := range c.Scopes {
		if sc.DHCPIoTDefaults {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// DisabledScopeNames returns the sorted names of every scope with
// DNSMasqDisabled set.
func (c *Cluster) DisabledScopeNames() []string {
	var names []string
	for name, sc := range c.Scopes {
		if sc.DNSMasqDisabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// HasScopes reports whether scope definitions are present.
func (c *Cluster) HasScopes() bool {
	return len(c.Scopes) > 0
}

func Load(path string) (*Cluster, error) {
	c, err := load(path)
	if err != nil {
		return nil, err
	}
	c.fillLocalNodeIPs()
	return c, nil
}

func load(path string) (*Cluster, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if _, serr := os.Stat(filepath.Join(SplitDir(path), manifestFileName)); serr == nil {
				return loadSplitRetry(SplitDir(path))
			}
		}
		return nil, fmt.Errorf("read cluster config %s: %w", path, err)
	}
	var c Cluster
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse cluster config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	// The legacy dry_run key can only be in the document if its name appears
	// literally or a string escape (a backslash) could spell it; skip the
	// extra decode otherwise.
	if bytes.Contains(data, []byte("dry_run")) || bytes.IndexByte(data, '\\') >= 0 {
		var keys map[string]json.RawMessage
		if json.Unmarshal(data, &keys) == nil {
			_, c.LegacyDryRun = keys["dry_run"]
		}
	}
	return &c, nil
}

// AsLoaded gives a configuration that was just saved what Load would add to it.
func (c *Cluster) AsLoaded() {
	c.LegacyDryRun = false
	c.fillLocalNodeIPs()
}

// fillLocalNodeIPs gives every scope without a node_ip this core's own address on it: the scope's override for this
// role, else the cluster's suffix for this role, else the last octet of this core's control address. node_ip is not
// replicated, so a scope that arrived through the configuration journal has none.
func (c *Cluster) fillLocalNodeIPs() {
	if c.Role == "" {
		return
	}
	var suffix string
	if c.ScopeDefaults != nil {
		suffix = c.ScopeDefaults.NodeIPSuffixes[c.Role]
	}
	for name, sc := range c.Scopes {
		if sc.NodeIP != "" {
			continue
		}
		if ip := LocalNodeIP(sc, c.Role, suffix, c.ControlAddr); ip != "" {
			sc.NodeIP = ip
			c.Scopes[name] = sc
		}
	}
}

// vrrpKey is where a VRRP ID must be unique: among the scopes of one VLAN ID (on every trunk, which may be one switch
// network), and among all untagged scopes (vlan 0).
type vrrpKey struct{ vlan, id int }

func vlanLabel(vlan int) string {
	if vlan == 0 {
		return "(untagged)"
	}
	return strconv.Itoa(vlan)
}

// VRRPReuse lists the VRRP IDs that more than one scope uses (on different VLANs), as "vrrp_id N: a, b". Cores before
// activation.VLANVRRPVersion refuse such a configuration.
func (c *Cluster) VRRPReuse() []string {
	byID := map[int][]string{}
	for name, sc := range c.Scopes {
		byID[sc.VRRPID] = append(byID[sc.VRRPID], name)
	}
	var out []string
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		if names := byID[id]; len(names) > 1 {
			slices.Sort(names)
			out = append(out, fmt.Sprintf("vrrp_id %d: %s", id, strings.Join(names, ", ")))
		}
	}
	return out
}

// LocalNodeIP is role's address on sc when sc has no node_ip of its own.
func LocalNodeIP(sc ScopeConfig, role, suffix, controlAddr string) string {
	if v := sc.NodeIPOverrides[role]; v != "" {
		return v
	}
	prefix, err := netip.ParsePrefix(sc.VIP)
	if err != nil || !prefix.Addr().Is4() {
		return ""
	}
	if suffix == "" {
		host, _, err := net.SplitHostPort(controlAddr)
		if err != nil {
			host = controlAddr
		}
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is4() {
			return ""
		}
		suffix = strconv.Itoa(int(a.As4()[3]))
	}
	o, err := strconv.Atoi(suffix)
	if err != nil || o < 0 || o > 255 {
		return ""
	}
	b := prefix.Masked().Addr().As4()
	b[3] = byte(o)
	return netip.PrefixFrom(netip.AddrFrom4(b), prefix.Bits()).String()
}

// Save validates c and writes it to path atomically. When the configuration at
// path is stored split (see MigrateToSplit) only the parts that changed are
// written, the manifest last; otherwise the single file is replaced through a
// temp file and a rename, so a process dying mid-write never leaves a corrupt
// or partial file on disk.
func Save(path string, c *Cluster) error {
	if splitActive(path) {
		return SaveSplit(SplitDir(path), c)
	}
	return saveSingle(path, c)
}

// Rewrite is Save for a configuration whose files may be damaged: every part is compared byte for byte.
func Rewrite(path string, c *Cluster) error {
	if splitActive(path) {
		return saveSplit(SplitDir(path), c, true)
	}
	return saveSingle(path, c)
}

func saveSingle(path string, c *Cluster) error {
	if err := c.validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal cluster config: %w", err)
	}
	if err := writeDurable(path, data, 0o600); err != nil {
		return fmt.Errorf("write cluster config: %w", err)
	}
	return nil
}

func (c *Cluster) validate() error {
	effective := c.SchemaVersion
	if effective == 0 {
		effective = 1
	}
	if effective == NodeFileSchema {
		return ErrNodeFile
	}
	if effective > CurrentSchemaVersion {
		return fmt.Errorf("config schema_version %d is newer than supported %d — upgrade dnshived",
			effective, CurrentSchemaVersion)
	}

	if c.ClusterID == "" {
		return fmt.Errorf("cluster_id is required")
	}
	if c.NodeID == "" {
		return fmt.Errorf("node_id is required")
	}
	switch c.Role {
	case RoleCore1, RoleCore2, RoleCore3:
	default:
		return fmt.Errorf("role must be core-1, core-2, or core-3 (got %q)", c.Role)
	}
	if c.ControlAddr == "" {
		return fmt.Errorf("control_addr is required")
	}
	if c.ProbeIntervalMS < 0 {
		return fmt.Errorf("probe_interval_ms must not be negative (got %d)", c.ProbeIntervalMS)
	}
	if c.ProbeIntervalMS > 0 && c.ProbeIntervalMS < 100 {
		return fmt.Errorf("probe_interval_ms %d too low (min 100ms) — risks a probe busy-loop", c.ProbeIntervalMS)
	}

	// Validate platform + scopes if present.
	if c.Platform != nil {
		if c.Platform.Mgmt == "" {
			return fmt.Errorf("platform.mgmt is required")
		}
	}

	if len(c.ReservationShelf) > MaxShelfEntries {
		return fmt.Errorf("reservation_shelf: more than %d entries", MaxShelfEntries)
	}
	if err := validateShelf(c.ReservationShelf); err != nil {
		return err
	}
	if err := validateParkedScopes(c.ParkedScopes, c.Scopes); err != nil {
		return err
	}

	// A scope can only be built on a known trunk, so platform is required
	// as soon as one exists. A zero-scope cluster runs without it.
	if len(c.Scopes) > 0 && c.Platform == nil {
		return fmt.Errorf("platform is required once scopes are configured")
	}

	// An empty PSK disables the witness/fencing protocol cluster-wide:
	// WitnessRequired is psk != "" and tokens HMAC against an empty key.
	if c.PSK == "" {
		return fmt.Errorf("psk is required — an empty psk silently disables the witness/fencing protocol cluster-wide, not just weakens it")
	}

	workerSet := make(map[string]bool)
	if c.Platform != nil {
		workerSet[c.Platform.Mgmt] = true // mgmt is "known" but not a worker
		for _, w := range c.Platform.Workers {
			workerSet[w] = true
		}
		for iface := range c.Platform.InterfaceLabels {
			if !workerSet[iface] || iface == c.Platform.Mgmt {
				return fmt.Errorf("platform.interface_labels: %q is not a configured worker interface", iface)
			}
		}
	}

	if c.Platform != nil {
		for iface, on := range c.Platform.Serving {
			if !workerSet[iface] {
				return fmt.Errorf("platform.serving: %q is not a configured interface", iface)
			}
			if on {
				continue
			}
			var active []string
			for name, sc := range c.Scopes {
				if sc.Parent == iface && !sc.DNSMasqDisabled {
					active = append(active, name)
				}
			}
			if len(active) > 0 {
				sort.Strings(active)
				shown := active
				if len(shown) > 8 {
					shown = shown[:8]
				}
				more := ""
				if len(active) > len(shown) {
					more = fmt.Sprintf(" and %d more", len(active)-len(shown))
				}
				return fmt.Errorf("platform.serving: %q cannot stop serving while %d active scope(s) are on it (%s%s): move them to another interface or disable them first", iface, len(active), strings.Join(shown, ", "), more)
			}
		}
	}

	vlanIDs := make(map[string]string)
	vrrpIDs := make(map[vrrpKey]string)
	mgmtVRRPID := 0
	vipHosts := make(map[string]string)

	if c.MgmtVIP != nil {
		if c.MgmtVIP.VIP == "" {
			return fmt.Errorf("mgmt_vip.vip is required when mgmt_vip is set")
		}
		if c.MgmtVIP.VRRPID < 1 || c.MgmtVIP.VRRPID > 255 {
			return fmt.Errorf("mgmt_vip: vrrp_id %d out of range (1-255)", c.MgmtVIP.VRRPID)
		}
		mgmtVRRPID = c.MgmtVIP.VRRPID
		mgmtHost, _, _ := strings.Cut(c.MgmtVIP.VIP, "/")
		vipHosts[mgmtHost] = "mgmt_vip"
	}

	for name, sc := range c.Scopes {
		if !scopeNamePattern.MatchString(name) {
			return fmt.Errorf("scope %q: name must match %s (used to build filenames, systemd unit names, and VLAN interface names)", name, scopeNamePattern.String())
		}
		if c.Platform != nil {
			if sc.Parent == c.Platform.Mgmt && sc.VLANID != 0 {
				return fmt.Errorf("scope %q: parent %q is the protected mgmt interface — only an untagged scope (vlan_id omitted) may use it", name, sc.Parent)
			}
			if !workerSet[sc.Parent] {
				return fmt.Errorf("scope %q: parent %q is not a configured worker interface", name, sc.Parent)
			}
		}
		if sc.VLANID != 0 && (sc.VLANID < 2 || sc.VLANID > 4094) {
			return fmt.Errorf("scope %q: vlan_id %d out of range (2-4094, or omitted entirely for an untagged scope) — VLAN 1 is conventionally reserved as the native/untagged VLAN and is not usable for a tagged scope interface", name, sc.VLANID)
		}
		vlanKey := fmt.Sprintf("%s|%d", sc.Parent, sc.VLANID)
		if prev, dup := vlanIDs[vlanKey]; dup {
			return fmt.Errorf("scope %q: vlan_id %d on parent %q conflicts with scope %q", name, sc.VLANID, sc.Parent, prev)
		}
		vlanIDs[vlanKey] = name
		if sc.VRRPID < 1 || sc.VRRPID > 255 {
			return fmt.Errorf("scope %q: vrrp_id %d out of range (1-255)", name, sc.VRRPID)
		}
		if sc.VRRPID == mgmtVRRPID {
			return fmt.Errorf("scope %q: vrrp_id %d conflicts with mgmt_vip", name, sc.VRRPID)
		}
		key := vrrpKey{vlan: sc.VLANID, id: sc.VRRPID}
		if prev, dup := vrrpIDs[key]; dup {
			return fmt.Errorf("scope %q: vrrp_id %d conflicts with scope %q on the same VLAN %s", name, sc.VRRPID, prev, vlanLabel(sc.VLANID))
		}
		vrrpIDs[key] = name
		if host, _, _ := strings.Cut(sc.VIP, "/"); host != "" {
			if prev, dup := vipHosts[host]; dup {
				return fmt.Errorf("scope %q: vip %s is already used by %s", name, host, prev)
			}
			vipHosts[host] = fmt.Sprintf("scope %q", name)
		}
		switch sc.PreferredWorker {
		case RoleCore1, RoleCore2, RoleCore3:
		default:
			return fmt.Errorf("scope %q: preferred_worker must be core-1, core-2, or core-3 (got %q)", name, sc.PreferredWorker)
		}
		if sc.VRRPVersion != 0 && sc.VRRPVersion != 2 && sc.VRRPVersion != 3 {
			return fmt.Errorf("scope %q: vrrp_version must be 2 or 3 (got %d)", name, sc.VRRPVersion)
		}
		if sc.AdvertIntMS < 0 {
			return fmt.Errorf("scope %q: advert_int_ms must not be negative (got %d)", name, sc.AdvertIntMS)
		}
		if sc.AdvertIntMS > 0 && sc.AdvertIntMS%1000 != 0 && sc.VRRPVersion != 3 {
			return fmt.Errorf("scope %q: advert_int_ms %d is sub-second, which requires vrrp_version=3 "+
				"(VRRPv2's wire format only supports whole-second advertisement intervals)", name, sc.AdvertIntMS)
		}
		if sc.AdvertIntMS > 255000 {
			return fmt.Errorf("scope %q: advert_int_ms %d out of range (max 255000ms, keepalived's own limit)", name, sc.AdvertIntMS)
		}
		if sc.DHCPLeaseTime != "" && sc.DHCPLeaseTime != "infinite" && !dhcpLeaseTimePattern.MatchString(sc.DHCPLeaseTime) {
			return fmt.Errorf("scope %q: dhcp_lease_time %q is not a valid dnsmasq duration (expected a number optionally suffixed with s/m/h/d, or \"infinite\")", name, sc.DHCPLeaseTime)
		}
		if sc.Color != "" && !scopeColorPattern.MatchString(sc.Color) {
			return fmt.Errorf("scope %q: color %q is not a valid 6-digit hex color (expected #rrggbb)", name, sc.Color)
		}
		if err := validateDNSRecords(sc.DNSRecords, fmt.Sprintf("scope %q", name)); err != nil {
			return err
		}
		if err := ValidateDHCPOptions(sc.DHCPOptions, fmt.Sprintf("scope %q", name)); err != nil {
			return err
		}
		if err := validateReservations(sc.Reservations, fmt.Sprintf("scope %q", name)); err != nil {
			return err
		}
		if err := validateReservations(sc.Shelved, fmt.Sprintf("scope %q shelf", name)); err != nil {
			return err
		}
	}

	if err := validateDNSRecords(c.GlobalDNSRecords, "global_dns_records"); err != nil {
		return err
	}
	if err := validateLocalDomains(c.LocalDomains); err != nil {
		return err
	}
	if err := c.Access.Validate(); err != nil {
		return err
	}
	if err := ValidateDHCPOptions(c.DefaultDHCPOptions, "default_dhcp_options"); err != nil {
		return err
	}

	for i, chk := range c.DefaultDNSChecks {
		if chk.Name == "" {
			return fmt.Errorf("default_dns_checks[%d]: name is required", i)
		}
		if !validDNSRecordTypes[chk.Type] {
			return fmt.Errorf("default_dns_checks[%d]: type must be one of %s (got %q)", i, dnsRecordTypesList, chk.Type)
		}
	}

	return nil
}

func (c *Cluster) ListenAddr() string {
	if c.BindAddr != "" {
		return c.BindAddr
	}
	if p := portOf(c.ControlAddr); p != "" {
		return ":" + p
	}
	return ":9443"
}

func portOf(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[i+1:]
		}
	}
	return ""
}

// ValidationResult holds all validation findings.
type ValidationResult struct {
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// OK returns true if there are no errors.
func (v ValidationResult) OK() bool { return len(v.Errors) == 0 }

// ValidateExtended runs comprehensive validation and collects ALL findings
// (not just the first error).
func (c *Cluster) ValidateExtended() ValidationResult {
	var r ValidationResult

	// Basic validation first.
	if err := c.validate(); err != nil {
		r.Errors = append(r.Errors, err.Error())
		// Don't return early — collect more findings.
	}

	for _, x := range c.DataConflicts() {
		r.Warnings = append(r.Warnings, x.Message)
	}

	// TLS validation.
	if c.TLSCert != "" || c.TLSKey != "" {
		if c.TLSCert == "" {
			r.Errors = append(r.Errors, "tls_cert is set but tls_key is missing")
		}
		if c.TLSKey == "" {
			r.Errors = append(r.Errors, "tls_key is set but tls_cert is missing")
		}
		if c.TLSCert != "" {
			if _, err := os.Stat(c.TLSCert); err != nil {
				r.Warnings = append(r.Warnings, fmt.Sprintf("tls_cert file not found on this host: %s (may exist on target)", c.TLSCert))
			}
		}
		if c.TLSKey != "" {
			if _, err := os.Stat(c.TLSKey); err != nil {
				r.Warnings = append(r.Warnings, fmt.Sprintf("tls_key file not found on this host: %s (may exist on target)", c.TLSKey))
			}
		}
	}

	// PSK validation.
	if c.PSK != "" && len(c.PSK) < 32 {
		r.Warnings = append(r.Warnings, fmt.Sprintf("psk is only %d characters — recommend 64+ hex characters", len(c.PSK)))
	}

	// TrustedHosts validation.
	for _, h := range c.TrustedHosts {
		if net.ParseIP(h) == nil {
			r.Errors = append(r.Errors, fmt.Sprintf("trusted_hosts: %q is not a valid IP address", h))
		}
	}
	if err := reachtargets.Validate(c.ReachTargets); err != nil {
		r.Errors = append(r.Errors, "reach_targets: "+err.Error())
	} else if len(c.ReachTargets) == 1 {
		r.Warnings = append(r.Warnings, "reach_targets has one address: when it is down, a core whose peers are gone does not serve alone; 3 are recommended")
	}
	if len(c.TrustedHosts) == 0 {
		r.Warnings = append(r.Warnings, "trusted_hosts is empty — the arbiter's token endpoints and /api/v1/ping accept requests from any source address")
	}

	// API token validation.
	tokenNames := make(map[string]bool)
	for _, t := range c.APITokens {
		if t.Name == "" {
			r.Errors = append(r.Errors, "api_tokens: token with empty name")
		}
		if t.Token == "" {
			r.Errors = append(r.Errors, fmt.Sprintf("api_tokens: token %q has empty token value", t.Name))
		}
		if t.Role != "readonly" && t.Role != "admin" && t.Role != "probe" && t.Role != "probe-admin" {
			r.Errors = append(r.Errors, fmt.Sprintf("api_tokens: token %q has invalid role %q (must be readonly, admin, probe, or probe-admin)", t.Name, t.Role))
		}
		if t.Expires != "" {
			exp, err := time.Parse(time.RFC3339, t.Expires)
			if err != nil {
				r.Errors = append(r.Errors, fmt.Sprintf("api_tokens: token %q has invalid expires format (must be RFC3339)", t.Name))
			} else if time.Now().After(exp) {
				r.Warnings = append(r.Warnings, fmt.Sprintf("api_tokens: token %q has expired (%s)", t.Name, t.Expires))
			} else if time.Until(exp) < 7*24*time.Hour {
				r.Warnings = append(r.Warnings, fmt.Sprintf("api_tokens: token %q expires within 7 days (%s)", t.Name, t.Expires))
			}
		}
		if tokenNames[t.Name] {
			r.Errors = append(r.Errors, fmt.Sprintf("api_tokens: duplicate token name %q", t.Name))
		}
		tokenNames[t.Name] = true
	}

	// Log level validation.
	switch c.EffectiveLogLevel() {
	case "auto", "debug", "info", "warning":
	default:
		r.Errors = append(r.Errors, fmt.Sprintf("log_level: invalid value %q (must be auto, debug, info, or warning)", c.LogLevel))
	}

	// Warnings (non-fatal). A missing PSK is a hard Error from validate()
	// above, so it isn't re-listed here.
	if len(c.APITokens) == 0 {
		r.Warnings = append(r.Warnings, "no api_tokens configured — API is unauthenticated")
	}
	if !c.TLSEnabled() && len(c.APITokens) > 0 {
		r.Warnings = append(r.Warnings, "api_tokens configured but TLS disabled — tokens transmitted in cleartext")
	}
	if c.DataDir == "" {
		r.Warnings = append(r.Warnings, "data_dir empty — using default /var/lib/dnshived")
	}

	if c.ScopeDefaults != nil && len(c.ScopeDefaults.NodeIPSuffixes) > 1 {
		seen := make(map[string]string, len(c.ScopeDefaults.NodeIPSuffixes))
		names := make([]string, 0, len(c.ScopeDefaults.NodeIPSuffixes))
		for name := range c.ScopeDefaults.NodeIPSuffixes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			suffix := c.ScopeDefaults.NodeIPSuffixes[name]
			if suffix == "" {
				continue
			}
			if other, dup := seen[suffix]; dup {
				r.Errors = append(r.Errors, fmt.Sprintf(
					"scope_defaults.node_ip_suffixes: %q and %q both use suffix %q — every scope that falls back to this default would get an identical node_ip on both, a real duplicate-address condition",
					other, name, suffix))
			}
			seen[suffix] = name
		}
	}

	if c.ScopeDefaults != nil {
		for name, suffix := range c.ScopeDefaults.NodeIPSuffixes {
			if suffix == "" {
				continue
			}
			if n, err := strconv.Atoi(suffix); err != nil || n < 1 || n > 254 {
				r.Errors = append(r.Errors, fmt.Sprintf(
					"scope_defaults.node_ip_suffixes: %q for %q must be a host number from 1 to 254", suffix, name))
			}
		}
	}

	if c.ScopeDefaults != nil && c.ScopeDefaults.VIPSuffix != "" {
		if n, err := strconv.Atoi(c.ScopeDefaults.VIPSuffix); err != nil || n < 0 || n > 255 {
			r.Errors = append(r.Errors, fmt.Sprintf(
				"scope_defaults.vip_suffix %q is not a valid IPv4 octet (0-255)",
				c.ScopeDefaults.VIPSuffix))
		}
	}

	for _, d := range c.DNSRebindAllow {
		if !rebindDomainRe.MatchString(d) {
			r.Errors = append(r.Errors, fmt.Sprintf("dns_rebind_allow %q is not a domain name (e.g. corp.example)", d))
		}
	}

	if err := validateCoreAddress("core_dns_address", c.CoreDNSAddress); err != "" {
		r.Errors = append(r.Errors, err)
	}
	if err := validateCoreAddress("core_dhcp_address", c.CoreDHCPAddress); err != "" {
		r.Errors = append(r.Errors, err)
	}
	if c.CoreDNSAddress != "" && c.CoreDNSAddress == c.CoreDHCPAddress {
		r.Errors = append(r.Errors, fmt.Sprintf(
			"core_dns_address and core_dhcp_address are both %q — the two core instances must bind distinct addresses",
			c.CoreDNSAddress))
	}

	if c.DNSRelayCacheSize < 0 {
		r.Errors = append(r.Errors, fmt.Sprintf("dnsrelay_cache_size %d must not be negative", c.DNSRelayCacheSize))
	}
	if c.ScopeStartBatch < 0 || c.ScopeStartBatch > maxScopeStartBatch {
		r.Errors = append(r.Errors, fmt.Sprintf("scope_start_batch %d must be 0 (default) to %d", c.ScopeStartBatch, maxScopeStartBatch))
	}
	if c.DNSRelayCacheMaxBytes < 0 {
		r.Errors = append(r.Errors, fmt.Sprintf("dnsrelay_cache_max_bytes %d must not be negative", c.DNSRelayCacheMaxBytes))
	}

	if c.BackupEnabled && c.BackupPassword == "" {
		r.Errors = append(r.Errors, "backup_enabled is true but backup_password is empty — automated backups need a password to encrypt with")
	}

	scopeNames := make([]string, 0, len(c.Scopes))
	for name := range c.Scopes {
		scopeNames = append(scopeNames, name)
	}
	sort.Strings(scopeNames)
	for _, name := range scopeNames {
		sc := c.Scopes[name]

		if sc.VIP != "" && sc.Gateway != "" {
			vipAddr, _, _ := strings.Cut(sc.VIP, "/")
			for _, gw := range splitGatewayList(sc.Gateway) {
				if vipAddr == gw {
					r.Warnings = append(r.Warnings, fmt.Sprintf(
						"scope %q: vip and gateway are the same address (%s) — this scope's own VIP is normally not also the router",
						name, gw))
				}
			}
		}

		if sc.NodeIP != "" {
			nodeAddr, _, err := net.ParseCIDR(sc.NodeIP)
			if err != nil {
				nodeAddr = net.ParseIP(sc.NodeIP)
			}
			if nodeAddr != nil {
				if start, end, ok := parseIPRange(sc.DHCPRange); ok {
					n := ipv4ToUint32(nodeAddr.To4())
					if nodeAddr.To4() != nil && n >= start && n <= end {
						r.Warnings = append(r.Warnings, fmt.Sprintf(
							"scope %q: node_ip %s falls inside this scope's own dhcp_range (%s-%s) — DHCP could hand this exact address to a client",
							name, sc.NodeIP, sc.DHCPRange[0], sc.DHCPRange[1]))
					}
				}
			}
		}

		addrErrs, addrWarns := validateScopeAddressing(name, sc)
		r.Errors = append(r.Errors, addrErrs...)
		r.Warnings = append(r.Warnings, addrWarns...)

		if len(sc.DNSRecords) == 0 && len(c.GlobalDNSRecords) == 0 {
			continue
		}
		overridden := sc.ClientDNSServer != ""
		if !overridden {
			effectiveOpts := sc.DHCPOptions
			if len(effectiveOpts) == 0 {
				effectiveOpts = c.DefaultDHCPOptions
			}
			overridden = dhcpOptionOverridesClientDNS(effectiveOpts)
		}
		if overridden {
			r.Warnings = append(r.Warnings, fmt.Sprintf(
				"scope %q: defines local DNS name(s) but its DNS server for clients (option 6) is set away from this scope's own dnsmasq — those names will be unreachable to clients on this scope. \"upstream\" only controls where THIS dnsmasq forwards queries it can't answer itself, not what clients are told to use.",
				name))
		}
	}

	for i := 0; i < len(scopeNames); i++ {
		a := c.Scopes[scopeNames[i]]
		aStart, aEnd, aOK := parseIPRange(a.DHCPRange)
		if !aOK {
			continue
		}
		for j := i + 1; j < len(scopeNames); j++ {
			b := c.Scopes[scopeNames[j]]
			bStart, bEnd, bOK := parseIPRange(b.DHCPRange)
			if !bOK {
				continue
			}
			if ipRangesOverlap(aStart, aEnd, bStart, bEnd) {
				r.Warnings = append(r.Warnings, fmt.Sprintf(
					"scope %q and scope %q: dhcp_range overlaps (%s-%s vs %s-%s) — legitimate if these are genuinely isolated segments, worth a second look if not",
					scopeNames[i], scopeNames[j], a.DHCPRange[0], a.DHCPRange[1], b.DHCPRange[0], b.DHCPRange[1]))
			}
		}
	}

	for i := 0; i < len(scopeNames); i++ {
		a := c.Scopes[scopeNames[i]]
		_, aNet, aErr := net.ParseCIDR(a.VIP)
		if aErr != nil {
			continue
		}
		for j := i + 1; j < len(scopeNames); j++ {
			b := c.Scopes[scopeNames[j]]
			_, bNet, bErr := net.ParseCIDR(b.VIP)
			if bErr != nil {
				continue
			}
			if subnetsOverlap(aNet, bNet) {
				r.Errors = append(r.Errors, fmt.Sprintf(
					"scope %q and scope %q: vip subnets overlap (%s vs %s) — every address in the smaller range collides with the same address in the larger one; no legitimate topology shares a subnet across two scopes",
					scopeNames[i], scopeNames[j], a.VIP, b.VIP))
			}
		}
	}

	return r
}

// subnetsOverlap reports whether two IPv4 networks share any address.
func subnetsOverlap(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

// minSaneVIPPrefix is a practical floor for a scope's VIP/node_ip CIDR
// prefix length.
const minSaneVIPPrefix = 8

func splitGatewayList(gateway string) []string {
	if gateway == "" {
		return nil
	}
	parts := strings.Split(gateway, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isNetworkOrBroadcastAddress reports whether ip is exactly ipNet's own
// network address or broadcast address.
func isNetworkOrBroadcastAddress(ip net.IP, ipNet *net.IPNet) bool {
	ip4 := ip.To4()
	base := ipNet.IP.To4()
	mask := net.IP(ipNet.Mask).To4()
	if ip4 == nil || base == nil || mask == nil {
		return false
	}
	if ip4.Equal(base) {
		return true
	}
	bcast := make(net.IP, 4)
	for i := range bcast {
		bcast[i] = base[i] | ^mask[i]
	}
	return ip4.Equal(bcast)
}

// validateScopeAddressing runs real syntax + coherence checks against one
// scope's own address fields.
func validateScopeAddressing(name string, sc ScopeConfig) (errs, warnings []string) {
	var vipNet *net.IPNet

	if sc.VIP != "" {
		ip, ipNet, err := net.ParseCIDR(sc.VIP)
		if err != nil {
			errs = append(errs, fmt.Sprintf("scope %q: vip %q is not a valid CIDR address (expected e.g. 192.168.100.1/24): %v", name, sc.VIP, err))
		} else {
			if ones, _ := ipNet.Mask.Size(); ones < minSaneVIPPrefix {
				errs = append(errs, fmt.Sprintf("scope %q: vip %q has an implausibly wide prefix (/%d) — almost certainly a typo (e.g. /2 instead of /24)", name, sc.VIP, ones))
			}
			if isNetworkOrBroadcastAddress(ip, ipNet) {
				errs = append(errs, fmt.Sprintf("scope %q: vip %q is the subnet's own network/broadcast address, never a usable host address", name, sc.VIP))
			}
			vipNet = &net.IPNet{IP: ip.Mask(ipNet.Mask), Mask: ipNet.Mask}
		}
	}

	for _, gw := range splitGatewayList(sc.Gateway) {
		gwIP := net.ParseIP(gw)
		if gwIP == nil {
			errs = append(errs, fmt.Sprintf("scope %q: gateway %q is not a valid IP address", name, gw))
		} else if vipNet != nil && !vipNet.Contains(gwIP) {
			errs = append(errs, fmt.Sprintf("scope %q: gateway %s is outside vip's own subnet (%s)", name, gw, vipNet.String()))
		} else if vipNet != nil && isNetworkOrBroadcastAddress(gwIP, vipNet) {
			errs = append(errs, fmt.Sprintf("scope %q: gateway %s is the subnet's own network/broadcast address, never a usable host address", name, gw))
		}
	}

	if sc.NodeIP != "" {
		if nodeIP, nodeIPNet, err := net.ParseCIDR(sc.NodeIP); err != nil {
			errs = append(errs, fmt.Sprintf("scope %q: node_ip %q is not a valid CIDR address (expected e.g. 192.168.100.22/24): %v", name, sc.NodeIP, err))
		} else if isNetworkOrBroadcastAddress(nodeIP, nodeIPNet) {
			errs = append(errs, fmt.Sprintf("scope %q: node_ip %q is the subnet's own network/broadcast address, never a usable host address", name, sc.NodeIP))
		}
	} else if len(sc.NodeIPOverrides) == 0 {
		warnings = append(warnings, fmt.Sprintf(
			"scope %q: node_ip is not set — a brand-new scope gets one derived automatically per node when committed through the web UI; an already-existing scope with neither node_ip nor a node_ip_overrides entry for a worker will stay stuck in VRRP FAULT forever on that worker (confirmed live: keepalived has no real IPv4 address to operate from on the VLAN interface) and never actually serve DHCP until you set one directly on this scope's own edit page (/scopes/%s, one field per worker)",
			name, name))
	}

	for i, label := range [2]string{"start", "end"} {
		addr := sc.DHCPRange[i]
		if addr == "" {
			continue
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			errs = append(errs, fmt.Sprintf("scope %q: dhcp_range %s %q is not a valid IP address", name, label, addr))
			continue
		}
		if vipNet != nil && !vipNet.Contains(ip) {
			errs = append(errs, fmt.Sprintf("scope %q: dhcp_range %s %s is outside vip's own subnet (%s)", name, label, addr, vipNet.String()))
		} else if vipNet != nil && isNetworkOrBroadcastAddress(ip, vipNet) {
			errs = append(errs, fmt.Sprintf("scope %q: dhcp_range %s %s is the subnet's own network/broadcast address, never a usable host address", name, label, addr))
		}
	}

	if sc.DHCPRange[0] != "" && sc.DHCPRange[1] != "" && sc.Gateway == "" {
		errs = append(errs, fmt.Sprintf(
			"scope %q: dhcp_range is set but gateway is empty — internal/dhcpcentralrender silently excludes this scope from DHCP entirely until gateway is set (a real live incident, not a style nit: the scope looks fully constructed — interface, gate, relay all report success — but central DHCP never serves it)",
			name))
	}

	return errs, warnings
}

// parseIPRange parses a ScopeConfig.DHCPRange [start, end] pair into
// comparable uint32 IPv4 values.
func parseIPRange(r [2]string) (start, end uint32, ok bool) {
	s := net.ParseIP(r[0])
	e := net.ParseIP(r[1])
	if s == nil || e == nil {
		return 0, 0, false
	}
	s4, e4 := s.To4(), e.To4()
	if s4 == nil || e4 == nil {
		return 0, 0, false
	}
	return ipv4ToUint32(s4), ipv4ToUint32(e4), true
}

func ipv4ToUint32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func ipRangesOverlap(aStart, aEnd, bStart, bEnd uint32) bool {
	if aStart > aEnd {
		aStart, aEnd = aEnd, aStart
	}
	if bStart > bEnd {
		bStart, bEnd = bEnd, bStart
	}
	return aStart <= bEnd && bStart <= aEnd
}

// validateParkedScopes checks only what keeps a parked scope addressable: its name, and that
// no live scope has the same one. The full scope rules run when it is enabled.
func validateParkedScopes(parked, live map[string]ScopeConfig) error {
	for name := range parked {
		if !ValidScopeName(name) {
			return fmt.Errorf("parked_scopes: %q is not a valid scope name", name)
		}
		if _, dup := live[name]; dup {
			return fmt.Errorf("parked_scopes: %q is also a live scope", name)
		}
	}
	return nil
}

func normalizedParked(parked map[string]ScopeConfig) map[string]ScopeConfig {
	if len(parked) == 0 {
		return nil
	}
	out := make(map[string]ScopeConfig, len(parked))
	for name, sc := range parked {
		sc.NodeIP = ""
		out[name] = sc
	}
	return out
}

// ValidDomainName reports whether name is acceptable as a local domain name.
func ValidDomainName(name string) bool { return domainNamePattern.MatchString(name) }

var rebindDomainRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*$`)

// validateShelf checks each shelved reservation on its own. Names may repeat across the shelf: the entries come from
// different scopes and nothing serves them. A MAC address and an id stay unique.
// ValidateShelf checks entries of the reservation shelf against each other.
func ValidateShelf(shelf []Reservation) error { return validateShelf(shelf) }

// Shelf is every shelved entry: the cluster's list, then the entries older versions kept with a scope, one per MAC.
func (c *Cluster) Shelf() []Reservation {
	out := slices.Clone(c.ReservationShelf)
	seen := map[string]bool{}
	for _, r := range out {
		seen[strings.ToLower(r.MAC)] = true
	}
	for _, name := range slices.Sorted(maps.Keys(c.Scopes)) {
		for _, r := range c.Scopes[name].Shelved {
			if !seen[strings.ToLower(r.MAC)] {
				seen[strings.ToLower(r.MAC)] = true
				out = append(out, r)
			}
		}
	}
	return out
}

func validateShelf(shelf []Reservation) error {
	macs := make(map[string]bool, len(shelf))
	ids := make(map[string]bool)
	for i := range shelf {
		if err := validateReservations(shelf[i:i+1], fmt.Sprintf("reservation shelf entry %d", i)); err != nil {
			return err
		}
		mac := strings.ToLower(shelf[i].MAC)
		if macs[mac] {
			return fmt.Errorf("reservation shelf entry %d: mac %q is already on the shelf", i, shelf[i].MAC)
		}
		macs[mac] = true
		if id := shelf[i].ID; id != "" {
			if ids[id] {
				return fmt.Errorf("reservation shelf entry %d: id %q is used by an earlier entry", i, id)
			}
			ids[id] = true
		}
	}
	return nil
}
