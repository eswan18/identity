// Package membudget bounds how much memory the server's expensive operations
// -- password hashing and image decoding -- may hold at once.
//
// Each operation's memory cost is known before it starts (argon2's m
// parameter; an image's header), so it reserves that much from one shared
// budget first and gives it back when done. Without this, concurrent requests
// each allocate independently: four simultaneous argon2 hashes at 64MiB, or
// one decoded avatar, is enough to exceed the pod's 256Mi limit and get it
// OOM-killed, which needs no account to trigger. With it, excess requests
// wait briefly and are then turned away, and the process stays up.
package membudget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

// ErrBusy means the budget stayed exhausted for the whole wait. The request
// should be refused with a "try again" response, not treated as a bug.
var ErrBusy = errors.New("membudget: server busy")

// ErrTooLarge means the request is bigger than the entire budget and could
// never be admitted.
var ErrTooLarge = errors.New("membudget: request exceeds total budget")

// Budget is a pool of bytes that callers reserve before allocating.
type Budget struct {
	sem   *semaphore.Weighted
	total int64
	wait  time.Duration
}

// New returns a budget of total bytes whose Acquire waits at most wait.
func New(total int64, wait time.Duration) *Budget {
	return &Budget{sem: semaphore.NewWeighted(total), total: total, wait: wait}
}

// Acquire reserves n bytes, waiting up to the budget's wait for them to come
// free. The returned release must be called (it is safe to call more than
// once).
func (b *Budget) Acquire(n int64) (release func(), err error) {
	if n > b.total {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooLarge, n, b.total)
	}
	ctx, cancel := context.WithTimeout(context.Background(), b.wait)
	defer cancel()
	if err := b.sem.Acquire(ctx, n); err != nil {
		return nil, ErrBusy
	}
	var once sync.Once
	return func() { once.Do(func() { b.sem.Release(n) }) }, nil
}

// Total is the process-wide budget in bytes.
//
// The pod's memory limit is 256Mi and GOMEMLIMIT (k8s/base/deployment.yaml)
// is 200MiB. Total (128MiB) plus the avatar upload budget (avatarUploads in
// pkg/httpserver, ~32MiB) leaves ~40MiB for the Go runtime and ordinary
// per-request allocations (bodies are capped at 64KiB). It admits two
// password hashes at once (2 x 64MiB), or one avatar decode (at most 96MiB)
// with logins waiting behind it -- enough for a service with a handful of
// users, where one login waiting a second behind another is invisible.
const Total = 128 << 20

// Default is the process-wide budget.
var Default = New(Total, 10*time.Second)
