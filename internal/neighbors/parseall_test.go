// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package neighbors

import (
	"strings"
	"testing"
)

func TestParseAll_GroupsByInterfaceLikeParse(t *testing.T) {
	const arp = `IP address       HW type     Flags       HW address            Mask     Device
172.18.0.51      0x1         0x2         bc:24:11:89:a5:80     *        ens19.1100
172.18.0.26      0x1         0x0         00:00:00:00:00:00     *        ens19.1100
172.19.0.51      0x1         0x2         bc:24:11:89:a5:80     *        ens19.1200
fe80::1          0x1         0x2         bc:24:11:89:a5:80     *        ens19.1200
`
	all, err := ParseAll(strings.NewReader(arp))
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"ens19.1100", "ens19.1200"} {
		one, _ := Parse(strings.NewReader(arp), iface)
		if len(all[iface]) != len(one) {
			t.Errorf("%s: ParseAll %v, Parse %v", iface, all[iface], one)
		}
	}
	if len(all["ens19.1100"]) != 2 || all["ens19.1100"][1].Complete || all["ens19.1200"][0].MAC != "bc:24:11:89:a5:80" {
		t.Errorf("ParseAll = %+v", all)
	}
}
