package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const vlanWPADTimeout = 2500 * time.Millisecond

// vlanWPADLookup is replaced in tests.
var vlanWPADLookup = func(ctx context.Context, server netip.Addr, name string) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, netip.AddrPortFrom(server, 53).String())
	}}
	return r.LookupNetIP(ctx, "ip4", name+".")
}

func vlanCheckWPAD(ctx context.Context, offers []vlanPick) {
	ctx, cancel := context.WithTimeout(ctx, vlanWPADTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for i := range offers {
		f := &offers[i].vlanScopeForm
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.WPADDNS = vlanWPADViaDNS(ctx, f.DNS, f.Domain, f.Search)
		}()
	}
	wg.Wait()
}

func vlanWPADViaDNS(ctx context.Context, dns, domain, search string) string {
	var names []string
	for _, d := range append([]string{domain}, strings.Split(search, ", ")...) {
		if n := "wpad." + strings.ToLower(d); d != "" && !slices.Contains(names, n) && len(names) < 4 {
			names = append(names, n)
		}
	}
	first, _, _ := strings.Cut(dns, ", ")
	server, err := netip.ParseAddr(first)
	switch {
	case err != nil:
		return "not checked: no DNS server offered"
	case len(names) == 0:
		return "not checked: no domain offered"
	// The address comes from an unknown DHCP server: it must not choose a public host for us to query.
	case !server.IsPrivate():
		return fmt.Sprintf("not checked: %s is not a private address", server)
	}
	for _, name := range names {
		addrs, err := vlanWPADLookup(ctx, server, name)
		var dnsErr *net.DNSError
		switch {
		case err == nil && len(addrs) > 0:
			return fmt.Sprintf("%s → %s", name, addrs[0].Unmap())
		case err == nil || errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		default:
			return fmt.Sprintf("could not ask %s from this web server", server)
		}
	}
	return "not found: " + strings.Join(names, ", ")
}
