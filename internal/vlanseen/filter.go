package vlanseen

import "fmt"

// A classic BPF instruction, in the layout the kernel takes (struct sock_filter).
type bpfInsn struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

const (
	opLdH  = 0x28 // ldh [k]
	opLdB  = 0x30 // ldb [k]
	opLdhX = 0x48 // ldh [x+k]
	opLdxM = 0xb1 // ldxb 4*([k]&0xf)
	opJeq  = 0x15
	opJset = 0x45
	opRet  = 0x06
)

type asmIns struct {
	op     uint16
	k      uint32
	jt, jf string
	label  string
}

// filterProgram keeps ARP and DHCP server replies (UDP source port 67), untagged or with a VLAN tag left in the
// frame, and drops everything else in the kernel, so a busy trunk costs little.
func filterProgram() []bpfInsn {
	var p []asmIns
	p = append(p,
		asmIns{op: opLdH, k: 12},
		asmIns{op: opJeq, k: etherVLAN, jt: "tag"},
		asmIns{op: opJeq, k: etherQinQ, jt: "tag", jf: "plain"},
	)
	block := func(label string, o uint32) {
		p = append(p,
			asmIns{label: label, op: opLdH, k: 12 + o},
			asmIns{op: opJeq, k: etherARP, jt: "accept"},
			asmIns{op: opJeq, k: etherIPv4, jf: "reject"},
			asmIns{op: opLdB, k: 23 + o},
			asmIns{op: opJeq, k: 17, jf: "reject"},
			asmIns{op: opLdH, k: 20 + o},
			asmIns{op: opJset, k: 0x1fff, jt: "reject"},
			asmIns{op: opLdxM, k: 14 + o},
			asmIns{op: opLdhX, k: 14 + o},
			asmIns{op: opJeq, k: 67, jt: "accept", jf: "reject"},
		)
	}
	block("plain", 0)
	block("tag", 4)
	p = append(p, asmIns{label: "accept", op: opRet, k: 262144}, asmIns{label: "reject", op: opRet, k: 0})
	pos := map[string]int{}
	for i, in := range p {
		if in.label != "" {
			pos[in.label] = i
		}
	}
	out := make([]bpfInsn, len(p))
	for i, in := range p {
		out[i] = bpfInsn{Code: in.op, K: in.k}
		jump := func(l string) uint8 {
			if l == "" {
				return 0
			}
			d := pos[l] - (i + 1)
			if d < 0 || d > 255 {
				panic(fmt.Sprintf("filter: jump %d at %d", d, i))
			}
			return uint8(d)
		}
		out[i].Jt, out[i].Jf = jump(in.jt), jump(in.jf)
	}
	return out
}
