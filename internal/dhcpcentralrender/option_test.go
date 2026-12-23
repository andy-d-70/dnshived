package dhcpcentralrender

import "testing"

func TestNumberedOption(t *testing.T) {
	for in, want := range map[string]string{
		"option:252,http://wpad.example.lan/wpad.dat": "252,http://wpad.example.lan/wpad.dat",
		"tag:x,option:19,0":                           "tag:x,19,0",
		"option:router,192.0.2.1":                     "option:router,192.0.2.1",
		"252,option:19":                               "252,19",
		"66,pxe.example.lan":                          "66,pxe.example.lan",
	} {
		if got := numberedOption.ReplaceAllString(in, "$1$2"); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}
