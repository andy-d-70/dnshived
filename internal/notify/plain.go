// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package notify

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Every alert, and the message that says it is over, has one headline and the same five lines below it, in words that
// need no knowledge of the software.
type plainText struct{ what, effect, todo string }

const (
	nothingToDo = "Nothing to do."
	allWorks    = "Everything works normally."
)

var plainByPrefix = map[string]plainText{
	"AGENT:UNSERVED":        {"A network gets no automatic addresses", "New devices there cannot connect.", "Check the servers and their network connection."},
	"AGENT:STANDALONE":      {"A server is working on its own", "Everything works, but there is no reserve.", "Check the other servers and the network between them."},
	"DESIRED:SPLIT":         {"The servers disagree about who looks after which network", "Usually none, it settles by itself.", "If it lasts over 15 minutes, check the server network."},
	"AGENT:TOKEN_DENY":      {"A server was not allowed to look after a network", "Usually none, another server does it.", "Nothing, unless it keeps coming back."},
	"AGENT:DRIFT":           {"A server corrected one of its own settings", "Usually none.", "Check that server if it keeps coming back."},
	"AGENT:HEALED":          {"A server setting is correct again", allWorks, nothingToDo},
	"AGENT:TOKEN_EXPIRE":    {"A server stopped looking after a network", "Usually none, another server takes over.", "Check that server if it keeps coming back."},
	"AGENT:RATE_LIMIT":      {"A device sends far too many requests", "Other devices are not affected.", "Find the device and check it."},
	"AGENT:SANITY":          {"A server noticed that something is not as expected", "Nothing is down.", "Open dnshived and look at that server."},
	"AGENT:WARN":            {"A server noticed something unusual", "Nothing is down.", "Open dnshived and look at that server."},
	"AGENT:BACKUP":          {"A backup was written", "None.", nothingToDo},
	"AGENT:LEASESYNC":       {"Address records were restored from a backup", "None.", nothingToDo},
	"AGENT:RELIABILITY":     {"A server's history of earlier faults was reset", "None.", nothingToDo},
	"AGENT:DECOMMISSION":    {"A network was removed", "It is no longer served, as configured.", nothingToDo},
	"FSM:TRANSITION":        {"A server changed how it takes part", "Usually none.", "Nothing, unless it keeps coming back."},
	"OUTAGE":                {"A server is waiting before it starts working", "It starts once it agrees with the other servers.", "If it lasts, check the network between the servers."},
	"CUTOVER":               {"A network was switched over without all checks", "Devices there may have problems.", "Test a device in that network."},
	"DNSMASQ":               {"The address and name service reported a problem", "Devices there may have problems.", "Open dnshived and look at that server."},
	"CONFIG:WARN":           {"A setting should be checked", "None, the setting is in use.", "Open dnshived and review the setting."},
	"PROBE:DHCP_FAIL":       {"A test device gets no automatic address", "New devices there may not be able to connect.", "Check that network and the servers."},
	"PROBE:DHCP_OK":         {"Automatic addresses work again", allWorks, nothingToDo},
	"PROBE:DNS_FAIL":        {"Names are not found", "Devices may not reach services by their name.", "Check that network and the name settings."},
	"PROBE:DNS_OK":          {"Names are found again", allWorks, nothingToDo},
	"PROBE:WATCH_FAIL":      {"A watched check failed", "The checked service may not work.", "Open the Probes page in dnshived."},
	"PROBE:WATCH_OK":        {"A watched check works again", allWorks, nothingToDo},
	"PROBE:ROGUE":           {"An unknown device hands out addresses", "Devices may get wrong addresses and lose access.", "Find that device and switch it off."},
	"DHCP:ROGUE":            {"An unknown device hands out addresses", "Devices may get wrong addresses and lose access.", "Find that device and switch it off."},
	"DHCP:UNANSWERED":       {"Devices asking for an address get no answer", "New devices there cannot connect.", "Check the servers and that network."},
	"STORE:PROBLEM":         {"A server has a problem with its copy of the data", "Service continues on the other servers.", "Open dnshived and check the Database line."},
	"PROBEHOST:UNREACHABLE": {"A test station does not answer", "Its checks are not running.", "Check that the test station is on and connected."},
}

// plainByMessage overrides the text of a kind when the event says something else than its usual case.
var plainByMessage = []struct {
	prefix, start string
	text          plainText
}{
	{"AGENT:BACKUP", "automated backup failed", plainText{"A backup could not be written", "There is no new backup.", "Check free disk space and the backup settings."}},
	{"AGENT:DECOMMISSION", "failed to persist", plainText{"Removing a network was not saved completely", "It may be removed again after a restart.", "Check that server."}},
	{"OUTAGE", "scopes are held", plainText{"Some networks are held back", "New devices there get no address.", "Check the network between the servers."}},
}

var unknownText = plainText{"A server reported a problem", "It may affect the service.", "Open dnshived and look at that server."}

func plain(prefix, message string) plainText {
	for _, m := range plainByMessage {
		if m.prefix == prefix && strings.HasPrefix(message, m.start) {
			return m.text
		}
	}
	if t, ok := plainByPrefix[prefix]; ok {
		return t
	}
	return unknownText
}

// What says in everyday words what a kind of event means.
func What(prefix string) string { return plain(prefix, "").what }

// Report is the content of an alert: the five lines every one of them has.
type Report struct {
	What, Where, Time, Effect, Todo string
}

// Say builds the message for a report.
func Say(class, level, cluster, link, title string, at time.Time, r Report) Message {
	line := func(s string) string { return trim(s, 100) }
	return Message{Class: class, Level: level, Cluster: cluster, At: at, Link: link, Title: title, Headline: title + ".",
		Details: []Detail{{Rows: []Fact{
			{Label: "What", Value: line(r.What)},
			{Label: "Where", Value: line(r.Where)},
			{Label: "Time", Value: line(r.Time)},
			{Label: "Effect", Value: line(r.Effect)},
			{Label: "To do", Value: line(r.Todo)},
		}}}}
}

// Solved is the message that says a problem of this kind is over.
func Solved(cluster, link, what, where string, at time.Time, loc *time.Location) Message {
	return Say(ClassNotify, LevelOK, cluster, link, "Solved: "+what, at, Report{
		What: "Solved. It was: " + what, Where: where, Time: "working again since " + Stamp(at, loc),
		Effect: "Everything works normally again.", Todo: nothingToDo,
	})
}

// Stamp is how alerts write a time.
func Stamp(t time.Time, loc *time.Location) string { return t.In(loc).Format("2006-01-02 15:04") }

// Named lists at most three names and counts the rest, so that the line stays one line.
func Named(one, many string, names []string) string {
	switch {
	case len(names) == 0:
		return "the whole cluster"
	case len(names) == 1:
		return one + " " + names[0]
	case len(names) <= 3:
		return many + " " + strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s %s and %d more", many, strings.Join(names[:3], ", "), len(names)-3)
}

var ipAddress = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)

var scopeName = regexp.MustCompile(`\bscope ([A-Za-z0-9][A-Za-z0-9_.-]*[A-Za-z0-9_])|^([A-Za-z0-9][A-Za-z0-9_.-]*): DHCP requests`)

// where names the networks an event is about, else the servers that reported it.
func where(events []Event) string {
	var networks, servers []string
	for _, e := range events {
		head, _, named := strings.Cut(e.Message, ": ")
		switch {
		case named && e.Prefix == "PROBEHOST:UNREACHABLE":
			return "test station " + head
		case named && e.Prefix == "STORE:PROBLEM":
			server, _, _ := strings.Cut(head, ",")
			servers = append(servers, server)
			continue
		// A test station's events start with the network they tested.
		case named && strings.HasPrefix(e.Prefix, "PROBE:") && !strings.Contains(head, " "):
			networks = append(networks, head)
		}
		for _, m := range scopeName.FindAllStringSubmatch(e.Message, -1) {
			networks = append(networks, m[1]+m[2])
		}
		if e.Node != "" {
			servers = append(servers, e.Node)
		}
	}
	slices.Sort(networks)
	slices.Sort(servers)
	networks, servers = slices.Compact(networks), slices.Compact(servers)
	switch {
	case len(networks) == 0 && len(servers) == 0:
		return "the whole cluster"
	case len(networks) == 0:
		return Named("server", "servers", servers)
	case len(servers) == 0:
		return Named("network", "networks", networks)
	}
	return Named("network", "networks", networks) + " (" + Named("server", "servers", servers) + ")"
}

// Alert builds the message for events of one kind; with several kinds the most frequent one is reported, so callers
// that must report each one pass them kind by kind.
func Alert(i Impact, cluster string, events []Event, loc *time.Location, link string) Message {
	groups := groupEvents(events)
	if len(groups) == 0 {
		return Say(ClassOf(i), LevelOf(i), cluster, link, i.String(), time.Time{}, Report{})
	}
	g := groups[0]
	var mine []Event
	for _, e := range events {
		if e.Prefix == g.prefix {
			mine = append(mine, e)
		}
	}
	t := plain(g.prefix, g.example)
	when := "since " + Stamp(g.first, loc)
	if g.count > 1 {
		when += fmt.Sprintf(", %d times until %s", g.count, g.last.In(loc).Format("15:04"))
	}
	place := where(mine)
	if strings.HasSuffix(g.prefix, ":ROGUE") {
		// The reader has to find the device.
		if ip := ipAddress.FindString(g.example); ip != "" {
			place += ", device " + ip
		}
	}
	return Say(ClassOf(i), LevelOf(i), cluster, link, t.what, events[len(events)-1].Time,
		Report{What: t.what, Where: place, Time: when, Effect: t.effect, Todo: t.todo})
}
