//go:build !linux

package vlanseen

import (
	"context"
	"errors"
)

// Sniff is only available on Linux.
func Sniff(context.Context, string, *Aggregator) error {
	return errors.New("vlanseen: listening on a trunk needs Linux")
}
