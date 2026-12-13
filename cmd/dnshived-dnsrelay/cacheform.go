package main

import "encoding/binary"

const (
	typeSOA        = 6
	typeOPT        = 41
	optionECS      = 8
	ednsUDPSize    = 1232
	plainUDPSize   = 512
	maxNegativeTTL = 900
)

// queryOpts is what of a query decides whether a stored answer may serve it and in which form.
type queryOpts struct {
	edns, do, cd bool
	noCache      bool
	udpSize      int
	questionEnd  int
}

// readQuery: anything but a plain recursive query with at most an OPT record, or one that sends a client subnet
// (RFC 7871, the answer depends on it), bypasses the cache.
func readQuery(q []byte) queryOpts {
	o := queryOpts{udpSize: plainUDPSize, noCache: true}
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:6]) != 1 || binary.BigEndian.Uint32(q[6:10]) != 0 || q[2]&0x01 == 0 {
		return o
	}
	end, ok := questionEndOffset(q)
	if !ok || end > len(q) {
		return o
	}
	o.questionEnd, o.cd = end, q[3]&0x10 != 0
	switch binary.BigEndian.Uint16(q[10:12]) {
	case 0:
		o.noCache = len(q) != end
		return o
	case 1:
	default:
		return o
	}
	rr := q[end:]
	if len(rr) < 11 || rr[0] != 0 || binary.BigEndian.Uint16(rr[1:3]) != typeOPT || rr[6] != 0 {
		return o
	}
	o.edns, o.do = true, rr[7]&0x80 != 0
	if size := int(binary.BigEndian.Uint16(rr[3:5])); size > plainUDPSize {
		o.udpSize = min(size, maxUDPAnswer)
	}
	data := rr[11:]
	if len(data) != int(binary.BigEndian.Uint16(rr[9:11])) {
		return o
	}
	for len(data) >= 4 {
		code, n := binary.BigEndian.Uint16(data), int(binary.BigEndian.Uint16(data[2:]))
		if code == optionECS || 4+n > len(data) {
			return o
		}
		data = data[4+n:]
	}
	o.noCache = len(data) != 0
	return o
}

// cacheForm returns the answer as it is stored (without OPT, which is meant for one hop only) and for how long.
// Negative answers are kept as long as their SOA allows (RFC 2308) and not at all without one.
func cacheForm(resp []byte, qtype uint16) ([]byte, uint32, bool) {
	if !isCacheableType(qtype) || len(resp) < 12 || resp[2]&0x02 != 0 {
		return nil, 0, false
	}
	rcode := resp[3] & 0x0f
	if rcode != 0 && rcode != 3 {
		return nil, 0, false
	}
	end, ok := questionEndOffset(resp)
	if !ok || binary.BigEndian.Uint16(resp[4:6]) != 1 || end > len(resp) {
		return nil, 0, false
	}
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	ns := int(binary.BigEndian.Uint16(resp[8:10]))
	ar := int(binary.BigEndian.Uint16(resp[10:12]))
	offset, ttl, soa, optAt := end, ^uint32(0), false, 0
	for i := range an + ns + ar {
		start := offset
		at, ok := skipRRName(resp, offset)
		if !ok || at+10 > len(resp) {
			return nil, 0, false
		}
		typ, rrTTL := binary.BigEndian.Uint16(resp[at:]), binary.BigEndian.Uint32(resp[at+4:])
		offset = at + 10 + int(binary.BigEndian.Uint16(resp[at+8:]))
		if offset > len(resp) {
			return nil, 0, false
		}
		switch {
		case typ == typeOPT:
			// Only a last record can be cut off without moving anything a compression pointer refers to.
			if i != an+ns+ar-1 || i < an+ns || rrTTL>>24 != 0 {
				return nil, 0, false
			}
			optAt = start
		case i < an:
			ttl = min(ttl, rrTTL)
		case i < an+ns && typ == typeSOA && offset-at-10 >= 22:
			soa = true
			ttl = min(ttl, rrTTL, binary.BigEndian.Uint32(resp[offset-4:]), maxNegativeTTL)
		}
	}
	if offset != len(resp) || (an == 0 || rcode == 3) && !soa || ttl == 0 || ttl == ^uint32(0) {
		return nil, 0, false
	}
	if optAt == 0 {
		return resp, ttl, true
	}
	stored := append([]byte(nil), resp[:optAt]...)
	binary.BigEndian.PutUint16(stored[10:12], uint16(ar-1))
	return stored, ttl, true
}

// forClient shapes a stored answer (the caller's own copy) for this query: its spelling of the name, an OPT record if
// it sent one, and over UDP a truncated answer if it does not fit.
func forClient(resp, query []byte, o queryOpts, udp, rewritten bool) []byte {
	if len(resp) < 12 {
		return resp
	}
	if !rewritten && o.questionEnd <= len(resp) && o.questionEnd > 12 {
		copy(resp[12:o.questionEnd], query[12:o.questionEnd])
	}
	resp[2] = resp[2]&^0x01 | query[2]&0x01
	resp[3] = resp[3]&^0x10 | query[3]&0x10
	limit := o.udpSize
	if o.edns {
		limit -= 11
	}
	if udp && len(resp) > limit {
		if end, ok := questionEndOffset(resp); ok && end <= len(resp) {
			resp = resp[:end]
			resp[2] |= 0x02
			clear(resp[6:12])
		}
	}
	if !o.edns {
		return resp
	}
	flags := byte(0)
	if o.do {
		flags = 0x80
	}
	binary.BigEndian.PutUint16(resp[10:12], binary.BigEndian.Uint16(resp[10:12])+1)
	return append(resp, 0, 0, typeOPT, ednsUDPSize>>8, ednsUDPSize&0xff, 0, 0, flags, 0, 0, 0)
}
