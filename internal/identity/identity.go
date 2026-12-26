// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package identity defines the node identity exchanged between peers
// during the cluster visibility handshake.
package identity

import (
	"dnshived/internal/fencing"
	"dnshived/internal/lease"
)

// Identity is what a node announces about itself during a handshake.
type Identity struct {
	ClusterID   string `json:"cluster_id"`
	NodeID      string `json:"node_id"`
	Role        string `json:"role"`
	Epoch       uint64 `json:"epoch"`
	Incarnation uint64 `json:"incarnation"`
	Generation  uint64 `json:"generation"`
	Version     string `json:"version"` // software version, e.g. "0.4.4-dev"

	// Leases is the set of ownership leases this node currently asserts, keyed
	// by scope.
	Leases map[string]lease.Lease `json:"leases,omitempty"`

	// Token is this node's current fencing token (epoch, generation).
	Token fencing.Token `json:"token"`

	// ClaimsQuorum is whether this node currently believes it has quorum.
	ClaimsQuorum bool `json:"claims_quorum"`

	// Serving is the set of scopes this node's DHCP gate is actually open for
	// right now, as of its last Reconcile tick.
	Serving []string `json:"serving,omitempty"`

	// Sees lists the roles that answer this node directly. Not omitempty: an empty list says "none", while older
	// versions send no list at all.
	Sees []string `json:"sees"`

	TrunkHealth map[string]bool `json:"trunk_health,omitempty"`

	TrunkScore map[string]int `json:"trunk_score,omitempty"`

	// Desired* describe this node's desired-state map so peers can detect
	// two maps with the same generation but different owners. DesiredOwners
	// is omitted for large maps; older versions announce none of these.
	DesiredGeneration    uint64            `json:"desired_generation,omitempty"`
	DesiredAuthoritative bool              `json:"desired_authoritative,omitempty"`
	DesiredHash          string            `json:"desired_hash,omitempty"`
	DesiredOwners        map[string]string `json:"desired_owners,omitempty"`

	// ConfigRevision and ConfigHash describe the committed cluster configuration
	// this node runs; MembershipEpoch is its membership epoch. Older versions
	// announce none of them.
	ConfigRevision  int64  `json:"config_revision,omitempty"`
	ConfigHash      string `json:"config_hash,omitempty"`
	ConfigHashV2    string `json:"config_hash_v2,omitempty"`
	MembershipEpoch int64  `json:"membership_epoch,omitempty"`
	// JournalRev is the configuration journal position this node's configuration is at (absent without the
	// journal). Under the journal ConfigRevision is counted per node and not comparable between nodes.
	JournalRev uint64 `json:"journal_rev,omitempty"`
	// StorageFormat names where the cluster keeps its data: 0 (absent) is the files.
	StorageFormat int `json:"storage_format,omitempty"`
}
