package main

import (
	"strings"
	"testing"
)

func TestWithGatewayOption(t *testing.T) {
	for _, tt := range []struct{ name, body, gateway, want string }{
		{"added", "option:ntp-server,10.0.0.5", "10.0.0.1", "option:router,10.0.0.1\noption:ntp-server,10.0.0.5"},
		{"empty body", "", "10.0.0.1", "option:router,10.0.0.1"},
		{"no gateway", "42,10.0.0.5", " ", "42,10.0.0.5"},
		{"has option 3", "3,10.0.0.254", "10.0.0.1", "3,10.0.0.254"},
		{"has named option 3", "option:router,10.0.0.254", "10.0.0.1", "option:router,10.0.0.254"},
		{"121 default route", "121,0.0.0.0/0,10.0.0.254", "10.0.0.1", "121,0.0.0.0/0,10.0.0.254"},
		{"121 without default", "121,10.9.0.0/16,10.0.0.2", "10.0.0.1", "option:router,10.0.0.1\n121,10.9.0.0/16,10.0.0.2"},
		{"tagged 3 is not for everyone", "tag:phones,3,10.0.0.9", "10.0.0.1", "option:router,10.0.0.1\ntag:phones,3,10.0.0.9"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := withGatewayOption(tt.body, tt.gateway); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDHCPBuilderOffersRouter(t *testing.T) {
	if !strings.Contains(string(dhcpOptionBuilderHTML("x")), `value="router"`) {
		t.Fatal("option 3 is not in the template builder")
	}
}
