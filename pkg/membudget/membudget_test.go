package membudget

import (
	"errors"
	"testing"
	"time"
)

func TestAcquire_RefusesMoreThanTheWholeBudget(t *testing.T) {
	b := New(100, time.Second)
	if _, err := b.Acquire(101); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Acquire(101) on a budget of 100: got %v, want ErrTooLarge", err)
	}
}

func TestAcquire_WaitsThenGivesUp(t *testing.T) {
	b := New(100, 20*time.Millisecond)
	release, err := b.Acquire(80)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := b.Acquire(30); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Acquire while 80/100 held: got %v, want ErrBusy", err)
	}
	if waited := time.Since(start); waited < 20*time.Millisecond {
		t.Fatalf("gave up after %v; should wait the full %v first", waited, 20*time.Millisecond)
	}
	release()
	r2, err := b.Acquire(30)
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	r2()
}

func TestAcquire_ConcurrentWithinBudget(t *testing.T) {
	b := New(100, time.Second)
	r1, err := b.Acquire(50)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := b.Acquire(50)
	if err != nil {
		t.Fatalf("two holders that together fit the budget must both be admitted: %v", err)
	}
	r1()
	r2()
}

func TestRelease_IsIdempotent(t *testing.T) {
	b := New(100, 20*time.Millisecond)
	release, err := b.Acquire(100)
	if err != nil {
		t.Fatal(err)
	}
	release()
	release() // must not hand back capacity it no longer holds
	r1, err := b.Acquire(100)
	if err != nil {
		t.Fatal(err)
	}
	defer r1()
	if _, err := b.Acquire(1); !errors.Is(err, ErrBusy) {
		t.Fatalf("a double release inflated the budget: got %v, want ErrBusy", err)
	}
}
