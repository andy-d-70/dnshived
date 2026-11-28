// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// dnshived-dhcp-server is the prototype DHCPv4 server of dnshived. It is not packaged and nothing starts it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore/vfs"
	"dnshived/internal/loglevel"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dnshived-dhcp-server:", err)
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", "", "scope configuration (JSON)")
	dataDir := flag.String("data", "/var/lib/dnshived/dhcp-server", "directory for the lease store and its key")
	listen := flag.String("listen", "", "address for relayed requests, e.g. 0.0.0.0:67 (empty: none)")
	direct := flag.Bool("direct", false, "also listen on each scope's interface for clients on that link")
	level := flag.String("log-level", "info", "log level")
	probeTimeout := flag.Duration("probe-timeout", dhcpserver.DefaultProbeTimeout, "how long an address check waits for an answer")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if err := loglevel.Set(*level); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("-config is required")
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	keys, err := dhcpserver.LoadOrCreateKey(filepath.Join(*dataDir, "leases.key"))
	if err != nil {
		return fmt.Errorf("lease store key: %w", err)
	}
	store, err := dhcpserver.OpenLeaseStore(filepath.Join(*dataDir, "leases"), vfs.OS{}, keys)
	if err != nil {
		return err
	}
	defer store.Close()
	leases, err := store.Leases()
	if err != nil {
		return fmt.Errorf("lease store cannot be read completely, refusing to serve: %w", err)
	}
	eng, err := dhcpserver.NewEngine(cfg, leases, time.Now)
	if err != nil {
		return err
	}
	listeners, err := openListeners(cfg, *listen, *direct)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	loglevel.Infof("[DHCPD:START] version %s, %d scopes, %d leases loaded, %d listeners", version, len(cfg.Scopes), len(leases), len(listeners))
	srv := dhcpserver.NewServer(eng, store, listeners, time.Now)
	srv.Prober = dhcpserver.NetProber{Timeout: *probeTimeout}
	return srv.Run(ctx)
}

func loadConfig(path string) (*dhcpserver.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return dhcpserver.LoadConfig(f)
}

func openListeners(cfg *dhcpserver.Config, listen string, direct bool) ([]dhcpserver.Listener, error) {
	var out []dhcpserver.Listener
	closeAll := func() {
		for _, l := range out {
			_ = l.Conn.Close()
		}
	}
	if listen != "" {
		c, err := net.ListenPacket("udp4", listen)
		if err != nil {
			return nil, fmt.Errorf("listen %s: %w", listen, err)
		}
		out = append(out, dhcpserver.Listener{Conn: c})
	}
	if direct {
		for _, sc := range cfg.Scopes {
			if sc.Interface == "" {
				continue
			}
			c, err := listenOnInterface(sc.Interface)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("scope %s: %w", sc.Name, err)
			}
			out = append(out, dhcpserver.Listener{Conn: c, Scope: sc.Name})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no listener: give -listen and/or -direct with scope interfaces")
	}
	return out, nil
}

// listenOnInterface binds 0.0.0.0:67 to one interface so broadcasts from that link reach this socket only.
func listenOnInterface(iface string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				return
			}
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); serr != nil {
				return
			}
			serr = syscall.BindToDevice(int(fd), iface)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	c, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:67")
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", iface, err)
	}
	return c, nil
}
