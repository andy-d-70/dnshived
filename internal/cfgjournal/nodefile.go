// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package cfgjournal

import (
	"bytes"
	"encoding/json"
	"fmt"

	"dnshived/internal/changeset"
	"dnshived/internal/config"
)

// A node file is what a core keeps in cluster.json while the database alone holds the configuration: identity, peers,
// keys, per-node settings and each scope's node address. Its schema_version is above what earlier versions accept, so
// they refuse to start on it instead of serving a configuration without scopes.
const (
	nodeSchemaKey = "node_schema_version" // the configuration's own schema_version
	nodeIPKey     = "node_ips"
	nodeIPField   = "node_ip"
)

var scopeGroups = []string{"scopes", "parked_scopes"}

// NodeFile returns the node file of c.
func NodeFile(c *config.Cluster) ([]byte, error) {
	t, err := changeset.Tree(c)
	if err != nil {
		return nil, err
	}
	full, ok := t.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: the configuration is not an object", ErrJournal)
	}
	out := map[string]any{}
	for k, v := range full {
		if Excluded[k] || changeset.IgnoredField("", k) {
			out[k] = v
		}
	}
	ips := map[string]any{}
	for _, group := range scopeGroups {
		scopes, _ := full[group].(map[string]any)
		own := map[string]any{}
		for name, sc := range scopes {
			if m, ok := sc.(map[string]any); ok && m[nodeIPField] != nil {
				own[name] = m[nodeIPField]
			}
		}
		if len(own) > 0 {
			ips[group] = own
		}
	}
	out[nodeIPKey] = ips
	if v, ok := out["schema_version"]; ok {
		out[nodeSchemaKey] = v
	}
	out["schema_version"] = config.NodeFileSchema
	return json.MarshalIndent(out, "", "  ")
}

// FromNodeFile joins a node file and the replicated tree of the database into the core's configuration. The node
// address of a scope the tree no longer has is dropped.
func FromNodeFile(raw []byte, tree any) (*config.Cluster, error) {
	var node map[string]any
	if err := decodeExact(raw, &node); err != nil {
		return nil, fmt.Errorf("%w: node file: %w", ErrJournal, err)
	}
	if n, _ := node["schema_version"].(json.Number); n.String() != fmt.Sprint(config.NodeFileSchema) {
		return nil, fmt.Errorf("%w: not a node file", ErrJournal)
	}
	out, ok := deepCopy(tree).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: the configuration is not an object", ErrJournal)
	}
	for k, v := range node {
		if Excluded[k] || changeset.IgnoredField("", k) {
			out[k] = v
		}
	}
	delete(out, "schema_version")
	if v, ok := node[nodeSchemaKey]; ok {
		out["schema_version"] = v
	}
	ips, _ := node[nodeIPKey].(map[string]any)
	for _, group := range scopeGroups {
		own, _ := ips[group].(map[string]any)
		scopes, _ := out[group].(map[string]any)
		for name, ip := range own {
			if m, ok := scopes[name].(map[string]any); ok {
				m[nodeIPField] = ip
			}
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	var c config.Cluster
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: the assembled configuration: %w", ErrJournal, err)
	}
	return &c, nil
}

// decodeExact keeps numbers as written.
func decodeExact(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(v)
}
