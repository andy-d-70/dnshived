// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package memlimit bounds the memory of a long-running process.
package memlimit

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
)

const (
	prSetTHPDisable = 41
	prGetTHPDisable = 42
	minLimit        = 64 << 20
)

// Apply switches transparent huge pages off for this process and sets Go's soft memory limit to percent of the
// host's RAM, unless GOMEMLIMIT is set. It returns what is in effect; an error means that part is not.
//
// With huge pages on, the kernel merges memory the Go runtime has already released back into 2 MB pages, and the
// process grows again while idle. The setting is inherited by child processes and changes nothing on the host.
func Apply(percent int) (string, error) {
	var errs []error
	pages := "huge pages off"
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetTHPDisable, 1, 0); errno != 0 {
		pages = "huge pages unchanged"
		errs = append(errs, fmt.Errorf("switch off transparent huge pages: %w", errno))
	}
	if env := os.Getenv("GOMEMLIMIT"); env != "" {
		return pages + ", memory limit from GOMEMLIMIT=" + env, errors.Join(errs...)
	}
	limit, err := hostShare("/proc/meminfo", percent)
	if err != nil {
		errs = append(errs, err)
		return pages + ", no memory limit", errors.Join(errs...)
	}
	debug.SetMemoryLimit(limit)
	return fmt.Sprintf("%s, soft memory limit %d MiB (%d%% of RAM)", pages, limit>>20, percent), errors.Join(errs...)
}

func hostShare(meminfo string, percent int) (int64, error) {
	f, err := os.Open(meminfo)
	if err != nil {
		return 0, fmt.Errorf("read host memory: %w", err)
	}
	defer f.Close()
	total, err := memTotal(f)
	if err != nil {
		return 0, fmt.Errorf("read host memory from %s: %w", meminfo, err)
	}
	if percent <= 0 || percent > 100 {
		return 0, fmt.Errorf("memory share %d%% out of range", percent)
	}
	return max(total/100*int64(percent), minLimit), nil
}

// memTotal returns the MemTotal line of /proc/meminfo in bytes.
func memTotal(r io.Reader) (int64, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || fields[0] != "MemTotal:" || fields[2] != "kB" {
			continue
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kb <= 0 || kb > 1<<50 {
			return 0, fmt.Errorf("bad MemTotal %q", fields[1])
		}
		return kb << 10, nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("no MemTotal line")
}
