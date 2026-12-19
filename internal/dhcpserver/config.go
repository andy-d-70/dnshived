// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	DefaultLeaseTime = 12 * time.Hour
	DefaultMinLease  = 5 * time.Minute
	DefaultMaxLease  = 7 * 24 * time.Hour

	floorLease = time.Minute
	ceilLease  = 365 * 24 * time.Hour
	// LeaseCeiling is the longest lease a scope or reservation may name, infinite aside.
	LeaseCeiling  = ceilLease
	maxScopeSize  = 1 << 16
	maxNameLen    = 64
	maxDomainLen  = 253
	maxExtraValue = 1024
	maxConfigSize = 16 << 20
)

var ErrConfig = errors.New("dhcp: invalid configuration")

// serverOwned options are set by the server itself and cannot be configured as extra options.
var serverOwned = map[uint8]bool{
	optPad: true, optRequestedIP: true, optLeaseTime: true, optOverload: true,
	optMessageType: true, optServerID: true, optParamList: true, optMessage: true, optMaxSize: true,
	optRenewalTime: true, optRebindTime: true, optClientID: true, optRelayAgent: true, optEnd: true,
}

// Config is the whole server configuration.
type Config struct {
	Scopes []Scope `json:"scopes"`
}

// Scope is one subnet the server hands out addresses in.
type Scope struct {
	Name          string        `json:"name"`
	Interface     string        `json:"interface,omitempty"`
	Subnet        netip.Prefix  `json:"subnet"`
	RangeStart    netip.Addr    `json:"range_start"`
	RangeEnd      netip.Addr    `json:"range_end"`
	ServerID      netip.Addr    `json:"server_id"`
	Routers       []netip.Addr  `json:"routers,omitempty"`
	DNSServers    []netip.Addr  `json:"dns_servers,omitempty"`
	Domain        string        `json:"domain,omitempty"`
	LeaseTime     Duration      `json:"lease_time,omitempty"`
	MinLease      Duration      `json:"min_lease,omitempty"`
	MaxLease      Duration      `json:"max_lease,omitempty"`
	Authoritative bool          `json:"authoritative,omitempty"`
	Exclude       []netip.Addr  `json:"exclude,omitempty"`
	Reservations  []Reservation `json:"reservations,omitempty"`
	Options       []ExtraOption `json:"options,omitempty"`
	Probe         string        `json:"probe,omitempty"`
	ProbeExempt   []string      `json:"probe_exempt,omitempty"`
	// Parts > 1: cores cannot share leases right now, so new addresses come only from every Parts-th address of the
	// pool, starting at Part.
	Part  int `json:"part,omitempty"`
	Parts int `json:"parts,omitempty"`
}

// Reservation fixes an address for one client, matched by MAC or by client identifier (option 61).
type Reservation struct {
	MAC       string     `json:"mac,omitempty"`
	ClientID  string     `json:"client_id,omitempty"`
	IP        netip.Addr `json:"ip"`
	LeaseTime Duration   `json:"lease_time,omitempty"`
	Probe     string     `json:"probe,omitempty"`
}

// ExtraOption is any further option as raw bytes in hex.
type ExtraOption struct {
	Code uint8  `json:"code"`
	Hex  string `json:"hex"`
	// VendorClass sends it only to clients whose vendor class contains this, Known ("yes" or "no") only to clients
	// with or without a reservation. Suppress removes the option, the server's default included.
	VendorClass string `json:"vendor_class,omitempty"`
	Known       string `json:"known,omitempty"`
	Suppress    bool   `json:"suppress,omitempty"`
}

func (o ExtraOption) conditional() bool { return o.VendorClass != "" || o.Known != "" || o.Suppress }

func (o ExtraOption) conditions() int {
	n := 0
	if o.VendorClass != "" {
		n++
	}
	if o.Known != "" {
		n++
	}
	return n
}

// Duration reads "12h", "30m" and the like from JSON; "infinite" is InfiniteLease.
type Duration time.Duration

// InfiniteLease is a lease that never expires (RFC 2132 lease time 0xffffffff), allowed as a scope's or a
// reservation's lease time outside the lease limits.
const InfiniteLease = Duration(math.MaxInt64)

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"12h\": %w", err)
	}
	if s == "infinite" {
		*d = InfiniteLease
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	if d == InfiniteLease {
		return json.Marshal("infinite")
	}
	return json.Marshal(time.Duration(d).String())
}

// LoadConfig reads and validates a JSON configuration; unknown fields are refused.
func LoadConfig(r io.Reader) (*Config, error) {
	dec := json.NewDecoder(io.LimitReader(r, maxConfigSize))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks every scope and fills the lease defaults.
func (c *Config) Validate() error {
	if len(c.Scopes) == 0 {
		return fmt.Errorf("%w: no scopes", ErrConfig)
	}
	names := map[string]bool{}
	for i := range c.Scopes {
		s := &c.Scopes[i]
		if err := s.validate(); err != nil {
			return fmt.Errorf("%w: scope %q: %w", ErrConfig, s.Name, err)
		}
		if names[s.Name] {
			return fmt.Errorf("%w: scope %q defined twice", ErrConfig, s.Name)
		}
		names[s.Name] = true
		for j := range i {
			o := &c.Scopes[j]
			if s.Subnet.Overlaps(o.Subnet) && (s.Interface == "" || s.Interface == o.Interface) {
				return fmt.Errorf("%w: scopes %q and %q overlap", ErrConfig, o.Name, s.Name)
			}
		}
	}
	return nil
}

func (s *Scope) validate() error {
	if s.Part < 0 || s.Parts < 0 || s.Part >= max(s.Parts, 1) {
		return fmt.Errorf("pool part %d of %d", s.Part, s.Parts)
	}
	if s.Name == "" || len(s.Name) > maxNameLen {
		return fmt.Errorf("name must be 1 to %d characters", maxNameLen)
	}
	if !s.Subnet.IsValid() || !s.Subnet.Addr().Is4() || s.Subnet.Bits() < 8 || s.Subnet.Bits() > 30 {
		return errors.New("subnet must be an IPv4 prefix between /8 and /30")
	}
	s.Subnet = s.Subnet.Masked()
	if !s.RangeStart.Is4() || !s.RangeEnd.Is4() || !s.Subnet.Contains(s.RangeStart) || !s.Subnet.Contains(s.RangeEnd) {
		return errors.New("range must lie inside the subnet")
	}
	if s.RangeEnd.Less(s.RangeStart) {
		return errors.New("range end is before range start")
	}
	if u32(s.RangeEnd)-u32(s.RangeStart)+1 > maxScopeSize {
		return fmt.Errorf("range is larger than %d addresses", maxScopeSize)
	}
	if !s.ServerID.Is4() || s.ServerID.IsUnspecified() {
		return errors.New("server_id must be an IPv4 address")
	}
	for _, a := range append(append(append([]netip.Addr{}, s.Routers...), s.DNSServers...), s.Exclude...) {
		if !a.Is4() {
			return fmt.Errorf("%v is not an IPv4 address", a)
		}
	}
	if len(s.Domain) > maxDomainLen || strings.ContainsAny(s.Domain, " \t\r\n") {
		return errors.New("domain is not a valid name")
	}
	if err := s.validateLeases(); err != nil {
		return err
	}
	if err := s.validateReservations(); err != nil {
		return err
	}
	if err := s.validateProbe(); err != nil {
		return err
	}
	for _, o := range s.Options {
		if serverOwned[o.Code] {
			return fmt.Errorf("option %d is set by the server", o.Code)
		}
		v, err := hex.DecodeString(o.Hex)
		if err != nil || len(v) > maxExtraValue {
			return fmt.Errorf("option %d: value must be hex, at most %d bytes", o.Code, maxExtraValue)
		}
		if o.Known != "" && o.Known != "yes" && o.Known != "no" {
			return fmt.Errorf("option %d: known must be yes or no", o.Code)
		}
	}
	return nil
}

func (s *Scope) validateLeases() error {
	if s.LeaseTime == 0 {
		s.LeaseTime = Duration(DefaultLeaseTime)
	}
	if s.MinLease == 0 {
		s.MinLease = Duration(DefaultMinLease)
	}
	if s.MaxLease == 0 {
		s.MaxLease = Duration(DefaultMaxLease)
	}
	lo, hi := time.Duration(s.MinLease), time.Duration(s.MaxLease)
	if lo < floorLease || hi > ceilLease || lo > hi {
		return fmt.Errorf("lease limits must satisfy %v <= min_lease <= max_lease <= %v", floorLease, ceilLease)
	}
	if lt := time.Duration(s.LeaseTime); s.LeaseTime != InfiniteLease && (lt < lo || lt > hi) {
		return fmt.Errorf("lease_time %v is outside [%v, %v]", lt, lo, hi)
	}
	for _, r := range s.Reservations {
		if lt := time.Duration(r.LeaseTime); lt != 0 && r.LeaseTime != InfiniteLease && (lt < lo || lt > hi) {
			return fmt.Errorf("reservation %v: lease_time %v is outside [%v, %v]", r.IP, lt, lo, hi)
		}
	}
	return nil
}

func (s *Scope) validateReservations() error {
	seen := newReservationSet(s.Subnet)
	for i := range s.Reservations {
		if err := seen.add(&s.Reservations[i]); err != nil {
			return err
		}
	}
	return nil
}

// reservationSet checks reservations one by one against the subnet and those accepted before.
type reservationSet struct {
	subnet             netip.Prefix
	network, broadcast uint32
	ips                map[netip.Addr]bool
	keys               map[string]bool
}

func newReservationSet(subnet netip.Prefix) *reservationSet {
	network, broadcast := subnetBounds(subnet)
	return &reservationSet{subnet: subnet, network: network, broadcast: broadcast, ips: map[netip.Addr]bool{}, keys: map[string]bool{}}
}

// add normalises r and records it, or says why it cannot be served; a refused one records nothing.
func (t *reservationSet) add(r *Reservation) error {
	if !t.subnet.Contains(r.IP) || u32(r.IP) == t.network || u32(r.IP) == t.broadcast {
		return fmt.Errorf("reservation %v is not a host address of the subnet", r.IP)
	}
	if t.ips[r.IP] {
		return fmt.Errorf("address %v is reserved twice", r.IP)
	}
	if r.MAC == "" && r.ClientID == "" {
		return fmt.Errorf("reservation %v needs a mac or a client_id", r.IP)
	}
	var keys []string
	if r.MAC != "" {
		hw, err := net.ParseMAC(r.MAC)
		if err != nil || len(hw) != 6 {
			return fmt.Errorf("reservation %v: mac %q is not an Ethernet address", r.IP, r.MAC)
		}
		r.MAC = hw.String()
		if t.keys["m"+r.MAC] {
			return fmt.Errorf("mac %s is reserved twice", r.MAC)
		}
		keys = append(keys, "m"+r.MAC)
	}
	if r.ClientID != "" {
		id, err := hex.DecodeString(r.ClientID)
		if err != nil || len(id) == 0 || len(id) > maxOptionLength {
			return fmt.Errorf("reservation %v: client_id must be hex", r.IP)
		}
		r.ClientID = hex.EncodeToString(id)
		if t.keys["c"+r.ClientID] {
			return fmt.Errorf("client id %s is reserved twice", r.ClientID)
		}
		keys = append(keys, "c"+r.ClientID)
	}
	t.ips[r.IP] = true
	for _, k := range keys {
		t.keys[k] = true
	}
	return nil
}

// DropBadReservations leaves out every reservation that would make Validate refuse the scope, the first of two that
// collide staying, and returns why for each. The lease limits of s must be set.
func (s *Scope) DropBadReservations() []string {
	bad := s.BadReservations()
	if len(bad) == 0 {
		return nil
	}
	var why []string
	kept := make([]Reservation, 0, len(s.Reservations))
	for i, r := range s.Reservations {
		if err, ok := bad[i]; ok {
			why = append(why, err.Error())
			continue
		}
		kept = append(kept, r)
	}
	s.Reservations = kept
	return why
}

// BadReservations says, by position, which reservations Validate would refuse and why. It changes nothing.
func (s *Scope) BadReservations() map[int]error {
	if !s.Subnet.IsValid() || !s.Subnet.Addr().Is4() {
		return nil
	}
	seen := newReservationSet(s.Subnet.Masked())
	lo, hi := time.Duration(s.MinLease), time.Duration(s.MaxLease)
	bad := map[int]error{}
	for i, r := range s.Reservations {
		if lt := time.Duration(r.LeaseTime); lt != 0 && r.LeaseTime != InfiniteLease && (lt < lo || lt > hi) {
			bad[i] = fmt.Errorf("reservation %v: lease time %v is outside [%v, %v]", r.IP, lt, lo, hi)
			continue
		}
		if err := seen.add(&r); err != nil {
			bad[i] = err
		}
	}
	return bad
}

func validProbe(m string) bool {
	return m == ProbeAuto || m == ProbeOff || m == ProbeARP || m == ProbeICMP || m == ProbeBoth
}

func needsInterface(m string) bool { return m == ProbeARP || m == ProbeBoth }

func (s *Scope) validateProbe() error {
	if !validProbe(s.Probe) {
		return fmt.Errorf("probe %q must be off, arp, icmp or both (empty: automatic)", s.Probe)
	}
	if needsInterface(s.Probe) && s.Interface == "" {
		return fmt.Errorf("probe %s needs the scope's interface", s.Probe)
	}
	for _, r := range s.Reservations {
		if !validProbe(r.Probe) || (needsInterface(r.Probe) && s.Interface == "") {
			return fmt.Errorf("reservation %v: probe %q is not usable here", r.IP, r.Probe)
		}
	}
	for _, k := range s.ProbeExempt {
		if _, ok := clientMatchKey(k); !ok {
			return fmt.Errorf("probe_exempt %q is neither a MAC nor a hex client id", k)
		}
	}
	return nil
}

// clientMatchKey turns a MAC or a hex client id into the engine's lookup key ("m"+MAC, "c"+hex).
func clientMatchKey(k string) (string, bool) {
	if hw, err := net.ParseMAC(k); err == nil && len(hw) == 6 {
		return "m" + hw.String(), true
	}
	id, err := hex.DecodeString(k)
	if err != nil || len(id) == 0 || len(id) > maxOptionLength {
		return "", false
	}
	return "c" + hex.EncodeToString(id), true
}

func u32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func fromU32(v uint32) [4]byte { return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

func subnetBounds(p netip.Prefix) (network, broadcast uint32) {
	mask := ^uint32(0) << (32 - p.Bits())
	network = u32(p.Addr()) & mask
	return network, network | ^mask
}
