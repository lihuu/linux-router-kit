package gateway

import (
	"context"
	"sync"
	"testing"
	"time"

	"linux-router-kit/internal/netstate"
)

func TestControlLoopDebounceUrgentAndSuppress(t *testing.T) {
	var (
		mu       sync.Mutex
		triggers []string
	)
	doneCh := make(chan string, 16)
	loop := &ControlLoop{
		Debounce:       80 * time.Millisecond,
		UrgentDelay:    15 * time.Millisecond,
		SelfSuppress:   60 * time.Millisecond,
		FallbackPeriod: 5 * time.Second,
		ReconcileFn: func(trigger string) error {
			mu.Lock()
			triggers = append(triggers, trigger)
			mu.Unlock()
			doneCh <- trigger
			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evCh := make(chan netstate.Event, 16)
	go loop.Run(ctx, evCh)

	// 1. Immediate boot reconcile.
	select {
	case tr := <-doneCh:
		if tr != "boot" {
			t.Fatalf("expected initial trigger 'boot', got %q", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for boot reconcile")
	}

	// 2. Firewall event immediately inside SelfSuppress window must be ignored.
	evCh <- netstate.Event{Kind: netstate.EventFirewall, Urgent: true, Detail: "nftables"}
	select {
	case tr := <-doneCh:
		t.Fatalf("self-induced firewall event should have been suppressed, got %q", tr)
	case <-time.After(35 * time.Millisecond):
	}

	// 3. After SelfSuppress passes, urgent firewall event must fire quickly (< 60ms).
	time.Sleep(45 * time.Millisecond)
	start := time.Now()
	evCh <- netstate.Event{Kind: netstate.EventFirewall, Urgent: true, Detail: "nftables"}
	select {
	case tr := <-doneCh:
		if tr != "firewall:nftables" {
			t.Fatalf("expected 'firewall:nftables', got %q", tr)
		}
		if elapsed := time.Since(start); elapsed > 70*time.Millisecond {
			t.Fatalf("urgent firewall trigger too slow: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for urgent firewall reconcile")
	}

	// 4. Burst of link/addr/route events must coalesce into a single debounced reconcile.
	time.Sleep(70 * time.Millisecond)
	evCh <- netstate.Event{Kind: netstate.EventLink, Detail: "ppp-wan"}
	evCh <- netstate.Event{Kind: netstate.EventAddr, Detail: "198.51.100.10/32"}
	evCh <- netstate.Event{Kind: netstate.EventRoute, Detail: "default"}
	select {
	case tr := <-doneCh:
		if tr != "link:ppp-wan" {
			t.Fatalf("expected coalesced trigger 'link:ppp-wan', got %q", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for coalesced reconcile")
	}
	// Ensure no duplicate reconcile fires from the burst.
	select {
	case tr := <-doneCh:
		t.Fatalf("unexpected extra reconcile after coalesced burst: %q", tr)
	case <-time.After(120 * time.Millisecond):
	}
}
