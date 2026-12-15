//go:build linux

package vlanseen

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	solPacket        = 263
	packetAuxdata    = 8
	packetAddMember  = 1
	packetMrPromisc  = 1
	tpStatusVlanOK   = 1 << 4
	soAttachFilter   = 26
	auxdataVlanTCIAt = 16
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Sniff listens on iface until ctx ends and feeds what it sees to agg. It needs CAP_NET_RAW and sends nothing.
func Sniff(ctx context.Context, iface string, agg *Aggregator) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("vlanseen: %w", err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("vlanseen: open packet socket: %w", err)
	}
	defer syscall.Close(fd)
	prog := filterProgram()
	fprog := struct {
		Len    uint16
		Filter *bpfInsn
	}{Len: uint16(len(prog)), Filter: &prog[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, soAttachFilter, uintptr(unsafe.Pointer(&fprog)), unsafe.Sizeof(fprog), 0); e != 0 {
		return fmt.Errorf("vlanseen: attach filter: %w", e)
	}
	runtime.KeepAlive(prog)
	if err := syscall.SetsockoptInt(fd, solPacket, packetAuxdata, 1); err != nil {
		return fmt.Errorf("vlanseen: auxdata: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		return fmt.Errorf("vlanseen: bind %s: %w", iface, err)
	}
	mreq := struct {
		Ifindex int32
		Typ     uint16
		Alen    uint16
		Addr    [8]byte
	}{Ifindex: int32(ifc.Index), Typ: packetMrPromisc}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), solPacket, packetAddMember, uintptr(unsafe.Pointer(&mreq)), unsafe.Sizeof(mreq), 0); e != 0 {
		return fmt.Errorf("vlanseen: promiscuous mode on %s: %w", iface, e)
	}
	tv := syscall.NsecToTimeval(1e9)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("vlanseen: receive timeout: %w", err)
	}
	buf, oob := make([]byte, 2048), make([]byte, 128)
	for ctx.Err() == nil {
		n, oobn, _, _, err := syscall.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			return fmt.Errorf("vlanseen: read %s: %w", iface, err)
		}
		if n <= 0 {
			continue
		}
		if ev, ok := Decode(buf[:n], auxVLAN(oob[:oobn])); ok {
			agg.Observe(iface, ev)
		}
	}
	return nil
}

// auxVLAN is the VLAN id the kernel reported next to a frame whose tag it took off.
func auxVLAN(oob []byte) int {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		if m.Header.Level == solPacket && m.Header.Type == packetAuxdata && len(m.Data) >= 20 {
			status := binary.NativeEndian.Uint32(m.Data[0:])
			tci := binary.NativeEndian.Uint16(m.Data[auxdataVlanTCIAt:])
			if status&tpStatusVlanOK != 0 || tci != 0 {
				return int(tci & 0x0fff)
			}
		}
	}
	return 0
}
