package main

import (
	"encoding/binary"
	"html/template"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"dnshived/internal/config"
)

// templateGatewaysFor moves the router addresses (option 3) and route gateways (option 121) of a DHCP template into the
// network of vip, keeping the host part. It returns the new body and one "old → new" per changed address.
func templateGatewaysFor(body, vip string) (string, []string) {
	p, err := netip.ParsePrefix(strings.TrimSpace(vip))
	if err != nil || !p.Addr().Is4() || p.Bits() > 30 {
		return body, nil
	}
	p = p.Masked()
	mask := ^uint32(0) >> p.Bits()
	netAddr := p.Addr().As4()
	base := binary.BigEndian.Uint32(netAddr[:])
	var changes []string
	move := func(field string) string {
		a, err := netip.ParseAddr(strings.TrimSpace(field))
		if err != nil || !a.Is4() || a.IsUnspecified() || p.Contains(a) {
			return field
		}
		b := a.As4()
		host := binary.BigEndian.Uint32(b[:]) & mask
		if host == 0 || host == mask {
			return field
		}
		binary.BigEndian.PutUint32(b[:], base|host)
		to := netip.AddrFrom4(b).String()
		if c := a.String() + " → " + to; !slices.Contains(changes, c) {
			changes = append(changes, c)
		}
		return to
	}
	lines := strings.Split(body, "\n")
	for n, line := range lines {
		f := strings.Split(line, ",")
		key := func(i int) string {
			k := strings.TrimSpace(f[i])
			k = strings.TrimPrefix(k, "dhcp-option-force=")
			return strings.TrimPrefix(k, "dhcp-option=")
		}
		i := 0
		for i < len(f)-1 && (strings.HasPrefix(key(i), "tag:") || strings.HasPrefix(key(i), "set:")) {
			i++
		}
		first, step := 0, 0
		switch key(i) {
		case "3", "option:router":
			first, step = i+1, 1
		case "121", "option:classless-static-route":
			first, step = i+2, 2
		default:
			continue
		}
		for j := first; j < len(f); j += step {
			f[j] = move(f[j])
		}
		lines[n] = strings.Join(f, ",")
	}
	return strings.Join(lines, "\n"), changes
}

// linkedDHCPBodyFor is the body a scope gets from a DHCP link.
func linkedDHCPBodyFor(body string, t Template, vip string) (string, []string) {
	if t.Kind != TemplateKindDHCP || !t.GenericGateways {
		return body, nil
	}
	return templateGatewaysFor(body, vip)
}

func templateForLink(link config.ContentLink, kind TemplateKind, store *TemplateStore) Template {
	id := link.SourceID
	if link.Kind == ContentLinkKindOptionSet {
		set, _ := store.OptionSetByID(id)
		id = set.TemplateRefs[kind]
	}
	t, _ := store.Get(id)
	return t
}

func templateRowsForScope(rows []templateRow, vip string) []templateRow {
	out := slices.Clone(rows)
	for i := range out {
		var changes []string
		out[i].Body, changes = linkedDHCPBodyFor(out[i].Body, out[i].Template, vip)
		if len(changes) > 0 {
			out[i].Hint = "Gateways are moved into this scope's network: " + strings.Join(changes, ", ")
		}
	}
	return out
}

func templatesHome(kind TemplateKind) string {
	if kind == TemplateKindDNS {
		return "/config/dns#tab-templates"
	}
	return "/config/dhcp#tab-templates"
}

func gatewayLines(lines []string) []string {
	var out []string
	for _, line := range lines {
		for _, f := range strings.Split(line, ",") {
			k := strings.TrimSpace(f)
			k = strings.TrimPrefix(strings.TrimPrefix(k, "dhcp-option-force="), "dhcp-option=")
			if strings.HasPrefix(k, "tag:") || strings.HasPrefix(k, "set:") {
				continue
			}
			switch k {
			case "3", "option:router", "121", "option:classless-static-route":
				out = append(out, line)
			}
			break
		}
	}
	return out
}

// linkedGatewayChanges lists the scopes whose router or route lines would change if the store went from before to after.
func linkedGatewayChanges(scopes map[string]config.ScopeConfig, before, after *TemplateStore) []string {
	next, _ := propagateLinkedScopes(scopes, after)
	show := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(l, "; ")
	}
	var out []string
	for name, sc := range scopes {
		link, ok := sc.ContentLinks["dhcp_options"]
		if !ok || !templateForLink(link, TemplateKindDHCP, before).GenericGateways && !templateForLink(link, TemplateKindDHCP, after).GenericGateways {
			continue
		}
		was, will := gatewayLines(sc.DHCPOptions), gatewayLines(next[name].DHCPOptions)
		if !slices.Equal(was, will) {
			out = append(out, name+": "+show(was)+" → "+show(will))
		}
	}
	sort.Strings(out)
	return out
}

func (s *TemplateStore) clone() *TemplateStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return &TemplateStore{Templates: slices.Clone(s.Templates), OptionSets: slices.Clone(s.OptionSets)}
}

// confirmLinkedGatewayChanges renders the confirmation page instead of saving when the edit would change the gateway
// of a linked scope, and reports whether it did.
func confirmLinkedGatewayChanges(w http.ResponseWriter, r *http.Request, store *TemplateStore, cfg *WebConfig, cancelHref string, edit func(*TemplateStore)) bool {
	if r.PostForm.Get("confirmed") == "1" {
		return false
	}
	c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
	if err != nil {
		return false
	}
	after := store.clone()
	edit(after)
	changes := linkedGatewayChanges(c.Scopes, store, after)
	if len(changes) == 0 {
		return false
	}
	var hidden strings.Builder
	for k, values := range r.PostForm {
		for _, v := range values {
			hidden.WriteString(`<input type="hidden" name="` + template.HTMLEscapeString(k) + `" value="` + template.HTMLEscapeString(v) + `">`)
		}
	}
	renderTemplate(w, collisionConfirmTmpl, collisionConfirmData{
		Intro:    "Saving this changes the gateways of the scopes that are linked to it:",
		Gateways: changes, HiddenFields: template.HTML(hidden.String()), CancelHref: cancelHref,
	}, "collision-confirm")
	return true
}

// routerOption is the value of the last option 3 line that applies to every client.
func routerOption(lines []string) (string, bool) {
	value, found := "", false
	for _, line := range lines {
		key, rest, _ := strings.Cut(strings.TrimSpace(line), ",")
		key = strings.TrimSpace(key)
		key = strings.TrimPrefix(strings.TrimPrefix(key, "dhcp-option-force="), "dhcp-option=")
		if key == "3" || key == "option:router" {
			value, found = strings.TrimSpace(rest), true
		}
	}
	return value, found
}

func withGatewayOption(body, gateway string) string {
	gateway = strings.TrimSpace(gateway)
	lines := strings.Split(body, "\n")
	if _, ok := routerOption(lines); ok || gateway == "" {
		return body
	}
	for _, line := range lines {
		f := strings.Split(line, ",")
		if k := strings.TrimSpace(f[0]); k != "121" && k != "option:classless-static-route" {
			continue
		}
		for _, v := range f[1:] {
			if strings.TrimSpace(v) == "0.0.0.0/0" {
				return body
			}
		}
	}
	if strings.TrimSpace(body) == "" {
		return "option:router," + gateway
	}
	return "option:router," + gateway + "\n" + body
}
