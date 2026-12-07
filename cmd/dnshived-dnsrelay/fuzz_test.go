package main

import "testing"

// A packet from a client must never panic the relay: its workers have no recover.
func FuzzQueryPath(f *testing.F) {
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 0, 0, 1, 0, 1})
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 2, 'i', 's', 2, 'i', 't', 3, 'd', 'n', 's', 0, 0, 16, 0, 3})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, msg []byte) {
		if !validateDNSQuery(msg) {
			return
		}
		qname, qtype, qclass, _ := parseQuestion(msg)
		parseRawQName(msg)
		questionEndOffset(msg)
		haikuReply(msg, qname, qtype, qclass)
		makeRefused(msg)
		makeServFail(msg)
		if end, ok := questionEndOffset(msg); ok {
			makeSynthesizedAnswer(msg, end, nil, 60, true)
		}
		resp := append([]byte(nil), msg...)
		if len(resp) >= 12 {
			asNoData(resp)
			rewriteResponseNames(resp, qname, "x.example")
		}
	})
}
