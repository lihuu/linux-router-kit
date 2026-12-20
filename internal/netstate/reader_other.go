//go:build !linux

package netstate

import (
	"context"
	"errors"
)

type stubReader struct{}

// NewReader returns a non-Linux stub reader so development and unit tests work on macOS/Windows.
func NewReader() Reader {
	return &stubReader{}
}

func (r *stubReader) Read(_ context.Context, _ ReadOptions) (Snapshot, error) {
	return Snapshot{}, errors.New("netstate live kernel reader requires Linux")
}
