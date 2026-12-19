// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package webauth

import "slices"

// Ignored returns the ignored VLAN numbers.
func (s *Store) Ignored() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.IgnoredVLANs == nil {
		return nil
	}
	return slices.Clone(*s.IgnoredVLANs)
}

// SetIgnored marks or unmarks vlan in d; call it inside Mutate. The list is never edited in place.
func SetIgnored(d *Store, vlan int, ignored bool) {
	var list []int
	if d.IgnoredVLANs != nil {
		list = slices.Clone(*d.IgnoredVLANs)
	}
	i, found := slices.BinarySearch(list, vlan)
	switch {
	case ignored && !found:
		list = slices.Insert(list, i, vlan)
	case !ignored && found:
		list = slices.Delete(list, i, i+1)
	default:
		return
	}
	if list == nil {
		list = []int{}
	}
	d.IgnoredVLANs = &list
}
