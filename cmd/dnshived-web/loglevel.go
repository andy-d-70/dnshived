package main

import (
	"context"
	"log"
	"time"

	"dnshived/internal/loglevel"
)

// followLogLevel takes the cluster's log_level from a core that answers.
func followLogLevel(ctx context.Context, ref *configRef) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			for _, n := range nodesIncludingSelf(ref.Load()) {
				s, err := fetchStatus(n)
				if err != nil {
					continue
				}
				if err := loglevel.Set(s.LogLevel); err != nil {
					log.Printf("[INIT] %v", err)
				}
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}
