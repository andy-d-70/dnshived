#!/usr/bin/env python3
"""Measure per-scope DNS and DHCP outages from a client host with an interface on every VLAN.

usage: sudo lab-outage-meter.py TARGETS.json OUT.json SECONDS
TARGETS: [{"scope","iface","vip","src","fast": bool, optional "dhcp_every": seconds}]
Ends after SECONDS or on SIGTERM/SIGINT. Sends DNS queries to the VIP and DHCPDISCOVERs
(never a REQUEST) on each interface.
"""
import heapq
import json
import queue
import selectors
import signal
import socket
import struct
import sys
import threading
import time

FAST = (0.1, 0.5)
SLOW = (1.0, 2.0)
TIMEOUT = 2.0
ETH_P_IP = 0x0800


def dns_query(qid):
    name = b"".join(bytes([len(p)]) + p for p in b"outage-meter.invalid".split(b".")) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + name + struct.pack(">HH", 1, 1)


def checksum(data):
    s = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def dhcp_discover(mac, xid):
    bootp = struct.pack(">BBBBIHH16x", 1, 1, 6, 0, xid, 0, 0x8000) + mac + bytes(10 + 192)
    bootp += b"\x63\x82\x53\x63" + b"\x35\x01\x01" + b"\x37\x04\x01\x03\x06\x33" + b"\xff"
    bootp += bytes(max(0, 300 - len(bootp)))
    udp = struct.pack(">HHHH", 68, 67, 8 + len(bootp), 0) + bootp
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), b"\xff" * 4)
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    return b"\xff" * 6 + mac + struct.pack(">H", ETH_P_IP) + ip + udp


# closing or re-hooking a packet socket waits for the kernel; many at once would stall the send loop
CLOSING = queue.SimpleQueue()


def close_in_background():
    while True:
        CLOSING.get().close()


class Target:
    def __init__(self, idx, cfg, sel):
        self.idx, self.cfg = idx, cfg
        self.mac = bytes([0x02, 0xDD, 0x0A, 0x00, idx >> 8, idx & 0xFF])
        self.every = dict(zip(("dns", "dhcp"), FAST if cfg.get("fast") else SLOW))
        if cfg.get("dhcp_every"):
            self.every["dhcp"] = cfg["dhcp_every"]
        self.sent = {"dns": [], "dhcp": []}  # [send time, reply time or None, answering MAC/None]
        self.sel, self.udp, self.raw, self.ifindex = sel, None, None, 0
        self.attach()

    def attach(self):
        """(Re)opens the sockets when the interface appeared or was recreated."""
        try:
            index = socket.if_nametoindex(self.cfg["iface"])
        except OSError:
            index = 0
        if index == self.ifindex:
            return
        for sock in (self.udp, self.raw):
            if sock:
                self.sel.unregister(sock)
                CLOSING.put(sock)
        self.udp, self.raw, self.ifindex = None, None, 0
        if not index:
            return
        cfg, sel = self.cfg, self.sel
        try:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, cfg["iface"].encode())
            self.udp.bind((cfg["src"], 0))
            self.udp.setblocking(False)
            self.raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)  # bind() below hooks it once
            self.raw.bind((cfg["iface"], ETH_P_IP))
            self.raw.setblocking(False)
            sel.register(self.udp, selectors.EVENT_READ, (self, "dns"))
            sel.register(self.raw, selectors.EVENT_READ, (self, "dhcp"))
        except OSError:
            for sock in (self.udp, self.raw):
                if sock:
                    sock.close()
            self.udp, self.raw = None, None
            return
        self.ifindex = index

    def send(self, kind):
        n = len(self.sent[kind])
        self.sent[kind].append([time.time(), None, None])
        if not self.raw:
            return
        try:
            if kind == "dns":
                self.udp.sendto(dns_query(n & 0xFFFF), (self.cfg["vip"], 53))
            else:
                self.raw.send(dhcp_discover(self.mac, (self.idx << 16) | (n & 0xFFFF)))
        except OSError:
            pass

    def receive(self, kind):
        sock = self.udp if kind == "dns" else self.raw
        while sock:
            try:
                data = sock.recv(2048)
            except OSError:
                return
            now, peer = time.time(), None
            if kind == "dns":
                if len(data) < 12 or not data[2] & 0x80:
                    continue
                n = struct.unpack(">H", data[:2])[0]
            else:
                if len(data) < 14 + 20 + 8 + 240 or data[23] != 17:
                    continue
                off = 14 + (data[14] & 0x0F) * 4
                if data[off:off + 4] != struct.pack(">HH", 67, 68) or data[off + 8] != 2:
                    continue
                xid = struct.unpack(">I", data[off + 12:off + 16])[0]
                if xid >> 16 != self.idx:
                    continue
                n, peer = xid & 0xFFFF, data[6:12].hex(":")
            if n < len(self.sent[kind]):
                row = self.sent[kind][n]
                if row[1] is None and now - row[0] <= TIMEOUT:
                    row[1], row[2] = now, peer


def summarise(rows, end):
    rows = [r for r in rows if r[0] <= end - TIMEOUT]
    outages, start = [], None
    for sent, reply, _ in rows:
        if reply is None:
            start = start or sent
        elif start:
            outages.append([round(start, 3), round(sent - start, 3)])
            start = None
    if start:
        outages.append([round(start, 3), round(rows[-1][0] - start, 3), "still down"])
    peers = []
    for sent, reply, peer in rows:
        if peer and (not peers or peers[-1][1] != peer):
            peers.append([round(sent, 3), peer])
    return {"sent": len(rows), "lost": sum(r[1] is None for r in rows), "outages": outages, "peers": peers}


def main():
    targets_file, out_file, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
    with open(targets_file) as f:
        cfgs = json.load(f)
    threading.Thread(target=close_in_background, daemon=True).start()
    sel = selectors.DefaultSelector()
    targets = [Target(i, c, sel) for i, c in enumerate(cfgs)]
    stop = []
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.append(1))
    begin = time.time()
    due = []
    for t in targets:
        for kind, every in t.every.items():
            due.append((begin + every * t.idx / len(targets), t.idx, kind))
    heapq.heapify(due)
    late, checked = 0.0, begin
    while not stop and time.time() - begin < seconds:
        now = time.time()
        if now - checked >= 0.5:
            checked = now
            for t in targets:
                t.attach()
        while due[0][0] <= now:
            at, idx, kind = heapq.heappop(due)
            late = max(late, now - at)
            targets[idx].send(kind)
            heapq.heappush(due, (max(at + targets[idx].every[kind], now), idx, kind))
        for key, _ in sel.select(max(0.0, due[0][0] - time.time())):
            target, kind = key.data
            target.receive(kind)
    end = time.time()
    out = {"begin": begin, "end": end, "max_send_delay": round(late, 3), "scopes": {}}
    for t in targets:
        out["scopes"][t.cfg["scope"]] = {
            "fast": bool(t.cfg.get("fast")),
            "dns": summarise(t.sent["dns"], end),
            "dhcp": summarise(t.sent["dhcp"], end),
        }
    with open(out_file, "w") as f:
        json.dump(out, f)


if __name__ == "__main__":
    main()
