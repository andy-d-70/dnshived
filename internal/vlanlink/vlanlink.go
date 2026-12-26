// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package vlanlink creates and deletes many VLAN interfaces over one netlink socket. Starting an ip process per step
// cost about 14 ms per interface; the kernel needs about one.
package vlanlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"syscall"
)

// Spec is one VLAN interface to create: Name on the interface with index Parent, brought up, with Addr if it is valid.
type Spec struct {
	Name   string
	Parent int
	VLANID int
	Addr   netip.Prefix
}

// Alias is the interface alias of a VLAN interface dnshived created. Removing the package deletes those and no other.
const Alias = "dnshived"

// ErrGroupInUse means an interface outside the wanted set is in the group used for deleting, so deleting the group
// would remove it too.
var ErrGroupInUse = errors.New("vlanlink: the delete group holds another interface")

// deleteGroup marks the interfaces of one Delete call ("dnsh"). Only the kernel reads it.
const deleteGroup uint32 = 0x646e7368

const (
	iflaIfname   = 3
	iflaLink     = 5
	iflaLinkinfo = 18
	iflaGroup    = 27
	iflaIfalias  = 20
	infoKind     = 1
	infoData     = 2
	vlanID       = 1
	dumpIntr     = 0x10
	attrTypeMask = 0x3fff
	maxName      = syscall.IFNAMSIZ - 1
)

var order = binary.NativeEndian

// Create creates the interfaces in order. The result holds one error (or nil) per spec; after an error the interface
// of that spec may exist half set up.
func Create(specs []Spec) []error {
	errs := make([]error, len(specs))
	var c *conn
	for i, s := range specs {
		if len(s.Name) == 0 || len(s.Name) > maxName || s.Parent <= 0 || s.Parent > math.MaxInt32 || s.VLANID < 1 || s.VLANID > 4094 {
			errs[i] = fmt.Errorf("vlanlink: invalid interface %q (parent index %d, VLAN %d)", s.Name, s.Parent, s.VLANID)
			continue
		}
		if c == nil {
			var err error
			if c, err = dial(); err != nil {
				errs[i] = err
				continue
			}
			defer c.close()
		}
		errs[i] = c.create(s)
	}
	return errs
}

func (c *conn) create(s Spec) error {
	info := append(attr(infoKind, []byte("vlan")), attr(infoData, attr(vlanID, order.AppendUint16(nil, uint16(s.VLANID))))...)
	body := ifinfo(0, 0, 0,
		attr(iflaIfname, cString(s.Name)),
		attr(iflaLink, order.AppendUint32(nil, uint32(s.Parent))),
		attr(iflaLinkinfo, info))
	if _, err := c.do(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body); err != nil {
		return fmt.Errorf("create %s: %w", s.Name, err)
	}
	index, err := c.index(s.Name)
	if err != nil {
		return fmt.Errorf("look up %s: %w", s.Name, err)
	}
	if _, err := c.do(syscall.RTM_NEWLINK, 0, ifinfo(index, syscall.IFF_UP, syscall.IFF_UP, attr(iflaIfalias, []byte(Alias)))); err != nil {
		return fmt.Errorf("link up %s: %w", s.Name, err)
	}
	if !s.Addr.IsValid() {
		return nil
	}
	family := byte(syscall.AF_INET)
	if s.Addr.Addr().Is6() {
		family = syscall.AF_INET6
	}
	addr := []byte{family, byte(s.Addr.Bits()), 0, 0}
	addr = order.AppendUint32(addr, uint32(index))
	raw := s.Addr.Addr().AsSlice()
	addr = append(addr, attr(syscall.IFA_LOCAL, raw)...)
	addr = append(addr, attr(syscall.IFA_ADDRESS, raw)...)
	if _, err := c.do(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, addr); err != nil {
		return fmt.Errorf("add %s to %s: %w", s.Addr, s.Name, err)
	}
	return nil
}

type link struct {
	index int32
	group uint32
	kind  string
}

// Delete removes the named VLAN interfaces with one request. Names that do not exist are skipped. Nothing is deleted
// when a name is not a VLAN interface or the delete group is in use by another interface.
func Delete(names []string) error {
	if len(names) == 0 {
		return nil
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.close()
	links, err := c.links()
	if err != nil {
		return err
	}
	wanted := make(map[string]link, len(names))
	for _, name := range names {
		l, ok := links[name]
		if !ok {
			continue
		}
		if l.kind != "vlan" {
			return fmt.Errorf("vlanlink: %s is not a VLAN interface", name)
		}
		wanted[name] = l
	}
	for name, l := range links {
		if _, ours := wanted[name]; !ours && l.group == deleteGroup {
			return fmt.Errorf("%w: %s", ErrGroupInUse, name)
		}
	}
	if len(wanted) == 0 {
		return nil
	}

	var marked []link
	// On failure the interfaces get their former group back, so a later call does not find the group occupied.
	restore := func() {
		for _, l := range marked {
			_ = c.setGroup(l.index, l.group)
		}
	}
	for name, l := range wanted {
		if err := c.setGroup(l.index, deleteGroup); err != nil {
			restore()
			return fmt.Errorf("mark %s: %w", name, err)
		}
		marked = append(marked, l)
	}
	if _, err := c.do(syscall.RTM_DELLINK, 0, ifinfo(0, 0, 0, attr(iflaGroup, order.AppendUint32(nil, deleteGroup)))); err != nil {
		restore()
		return fmt.Errorf("delete %d interfaces: %w", len(wanted), err)
	}
	return nil
}

func (c *conn) setGroup(index int32, group uint32) error {
	_, err := c.do(syscall.RTM_NEWLINK, 0, ifinfo(index, 0, 0, attr(iflaGroup, order.AppendUint32(nil, group))))
	return err
}

func (c *conn) index(name string) (int32, error) {
	replies, err := c.do(syscall.RTM_GETLINK, 0, ifinfo(0, 0, 0, attr(iflaIfname, cString(name))))
	if err != nil {
		return 0, err
	}
	for _, r := range replies {
		if len(r) >= syscall.SizeofIfInfomsg {
			return int32(order.Uint32(r[4:])), nil
		}
	}
	return 0, syscall.ENODEV
}

// links lists every interface by name. A dump the kernel marks as interrupted by a change is taken again.
func (c *conn) links() (map[string]link, error) {
	for range 5 {
		out := map[string]link{}
		interrupted := false
		c.seq++
		if err := c.send(syscall.RTM_GETLINK, syscall.NLM_F_DUMP, ifinfo(0, 0, 0)); err != nil {
			return nil, err
		}
		err := c.receive(func(typ, flags uint16, body []byte) (bool, error) {
			if flags&dumpIntr != 0 {
				interrupted = true
			}
			switch {
			case typ == syscall.NLMSG_DONE:
				return true, nil
			case typ == syscall.RTM_NEWLINK && len(body) >= syscall.SizeofIfInfomsg:
				l := link{index: int32(order.Uint32(body[4:]))}
				name := ""
				attributes(body[syscall.SizeofIfInfomsg:], func(t uint16, v []byte) {
					switch t {
					case iflaIfname:
						name = goString(v)
					case iflaGroup:
						if len(v) >= 4 {
							l.group = order.Uint32(v)
						}
					case iflaLinkinfo:
						attributes(v, func(t uint16, v []byte) {
							if t == infoKind {
								l.kind = goString(v)
							}
						})
					}
				})
				if name != "" {
					out[name] = l
				}
			}
			return false, nil
		})
		if err != nil {
			return nil, fmt.Errorf("list interfaces: %w", err)
		}
		if !interrupted {
			return out, nil
		}
	}
	return nil, errors.New("vlanlink: interfaces kept changing while being listed")
}

type conn struct {
	fd  int
	seq uint32
	buf []byte
}

func dial() (*conn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	c := &conn{fd: fd, buf: make([]byte, 1<<17)}
	// A reply that never comes must not hang the caller.
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 10}); err != nil {
		c.close()
		return nil, fmt.Errorf("netlink receive timeout: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		c.close()
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	return c, nil
}

func (c *conn) close() { _ = syscall.Close(c.fd) }

func (c *conn) send(typ, flags uint16, body []byte) error {
	msg := order.AppendUint32(make([]byte, 0, syscall.NLMSG_HDRLEN+len(body)), uint32(syscall.NLMSG_HDRLEN+len(body)))
	msg = order.AppendUint16(msg, typ)
	msg = order.AppendUint16(msg, flags|syscall.NLM_F_REQUEST)
	msg = order.AppendUint32(msg, c.seq)
	msg = order.AppendUint32(msg, 0)
	msg = append(msg, body...)
	return syscall.Sendto(c.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

// receive hands every message answering the last request to each until it reports done or fails.
func (c *conn) receive(each func(typ, flags uint16, body []byte) (bool, error)) error {
	for {
		n, _, err := syscall.Recvfrom(c.fd, c.buf, syscall.MSG_TRUNC)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("netlink receive: %w", err)
		}
		if n > len(c.buf) {
			return fmt.Errorf("netlink reply of %d bytes does not fit", n)
		}
		for b := c.buf[:n]; len(b) >= syscall.NLMSG_HDRLEN; {
			l := int(order.Uint32(b))
			if l < syscall.NLMSG_HDRLEN || l > len(b) {
				return errors.New("netlink reply is malformed")
			}
			if order.Uint32(b[8:]) == c.seq {
				done, err := each(order.Uint16(b[4:]), order.Uint16(b[6:]), b[syscall.NLMSG_HDRLEN:l])
				if done || err != nil {
					return err
				}
			}
			b = b[min(len(b), (l+3)&^3):]
		}
	}
}

// do sends one request and waits for the kernel's acknowledgement, returning the messages before it.
func (c *conn) do(typ, flags uint16, body []byte) ([][]byte, error) {
	c.seq++
	if err := c.send(typ, flags|syscall.NLM_F_ACK, body); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	var replies [][]byte
	err := c.receive(func(typ, _ uint16, body []byte) (bool, error) {
		if typ != syscall.NLMSG_ERROR {
			replies = append(replies, append([]byte(nil), body...))
			return false, nil
		}
		if len(body) < 4 {
			return false, errors.New("netlink error reply is too short")
		}
		if code := int32(order.Uint32(body)); code != 0 {
			return false, syscall.Errno(-code)
		}
		return true, nil
	})
	return replies, err
}

func ifinfo(index int32, flags, change uint32, attrs ...[]byte) []byte {
	b := make([]byte, syscall.SizeofIfInfomsg)
	order.PutUint32(b[4:], uint32(index))
	order.PutUint32(b[8:], flags)
	order.PutUint32(b[12:], change)
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func attr(typ uint16, value []byte) []byte {
	b := order.AppendUint16(make([]byte, 0, 8+len(value)), uint16(4+len(value)))
	b = order.AppendUint16(b, typ)
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func attributes(b []byte, each func(typ uint16, value []byte)) {
	for len(b) >= 4 {
		l := int(order.Uint16(b))
		if l < 4 || l > len(b) {
			return
		}
		each(order.Uint16(b[2:])&attrTypeMask, b[4:l])
		b = b[min(len(b), (l+3)&^3):]
	}
}

func cString(s string) []byte { return append([]byte(s), 0) }

func goString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
