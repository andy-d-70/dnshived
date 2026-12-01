// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"slices"
	"strings"

	"dnshived/internal/activation"
	"dnshived/internal/config"
)

// vrrpReuseGuard evaluates whether every configured core runs activation.VLANVRRPVersion; nil in tests that do not
// set it (no check).
var vrrpReuseGuard func() activation.Result

// checkVRRPReuse refuses a configuration that reuses a VRRP ID on another VLAN for the first time while a core still
// runs a version that checks the old, cluster-wide rule (it could not load the configuration any more). A reuse that
// live already has is not checked again.
func checkVRRPReuse(live, next *config.Cluster) error {
	if vrrpReuseGuard == nil || next == nil {
		return nil
	}
	reuse := next.VRRPReuse()
	if len(reuse) == 0 || (live != nil && slices.Equal(live.VRRPReuse(), reuse)) {
		return nil
	}
	res := vrrpReuseGuard()
	if res.Active {
		return nil
	}
	var blocking []string
	for _, b := range res.Blocking {
		blocking = append(blocking, fmt.Sprintf("%s (%s)", b.Name, b.Reason))
	}
	return fmt.Errorf("%s: a VRRP ID used on more than one VLAN needs every core on %s or newer; waiting for %s",
		reuse[0], activation.VLANVRRPVersion, strings.Join(blocking, ", "))
}
