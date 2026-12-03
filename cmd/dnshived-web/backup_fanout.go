// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"sync"
)

// createBackups makes a backup and reports on how many cores it was made. A core names its file by the second and,
// with replication on, copies it to the others: asking every core then lets the copies overwrite each other's
// files, so only one core is asked. Without replication every core makes its own.
func createBackups(nodes []NodeConfig, replicated bool, create func(NodeConfig) error) (made int, failed []string) {
	if replicated {
		for _, n := range nodes {
			err := create(n)
			if err == nil {
				return 1, failed
			}
			failed = append(failed, n.displayName()+": "+err.Error())
			if noAnswerInTime(err) {
				break // it may still be writing one; a second core would race it
			}
		}
		return 0, failed
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := create(n)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = append(failed, n.displayName()+": "+err.Error())
				return
			}
			made++
		}()
	}
	wg.Wait()
	slices.Sort(failed)
	return made, failed
}
