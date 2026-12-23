// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsprobe

import (
	"slices"
	"testing"
)

func TestParseAnswersReturnsEveryAddress(t *testing.T) {
	t.Parallel()
	msg := []byte{0, 7, 0x81, 0x80, 0, 0, 0, 2, 0, 0, 0, 0}
	for _, last := range []byte{1, 2} {
		msg = append(msg, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, last)
	}
	_, all, ok := parseAnswers(msg, 7, 1)
	if !ok || !slices.Equal(all, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Errorf("answers = %q, ok %v", all, ok)
	}
	if _, first, _ := parseResponse(msg, 7, 1); first != "192.0.2.1" {
		t.Errorf("first = %q", first)
	}
}
