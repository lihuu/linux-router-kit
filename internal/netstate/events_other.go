//go:build !linux

package netstate

import (
	"context"
	"errors"
)

type stubWatcher struct{}

// NewWatcher returns a non-Linux stub watcher.
func NewWatcher() Watcher {
	return &stubWatcher{}
}

func (w *stubWatcher) Watch(_ context.Context) (<-chan Event, error) {
	return nil, errors.New("netstate kernel event watcher requires Linux")
}
