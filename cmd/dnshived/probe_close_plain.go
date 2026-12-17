// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"dnshived/internal/probepin"
)

var probeClosePlainWait = 30 * time.Second

// closeProbePlain switches a just pinned probe host's unencrypted API off, over the pinned connection. The probe
// is still restarting after its adoption, so it is asked until it answers.
func closeProbePlain(addr string, pin probeTLSPin, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	url := "https://" + net.JoinHostPort(host, pin.Port) + "/api/v1/config"
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: probepin.Config(pin.Fingerprint)}}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(probeClosePlainWait)
	for {
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"plain_http":false}`))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
				return nil
			}
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(2 * time.Second)
	}
}
