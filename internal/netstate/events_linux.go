//go:build linux

package netstate

import (
	"context"
	"fmt"
	"sync"
	"time"

	mnetlink "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type linuxWatcher struct{}

// NewWatcher returns a Linux Netlink watcher subscribing to link, address,
// route, and nftables netfilter kernel event groups.
func NewWatcher() Watcher {
	return &linuxWatcher{}
}

func (w *linuxWatcher) Watch(ctx context.Context) (<-chan Event, error) {
	out := make(chan Event, 64)
	done := make(chan struct{})

	linkCh := make(chan netlink.LinkUpdate, 32)
	addrCh := make(chan netlink.AddrUpdate, 32)
	routeCh := make(chan netlink.RouteUpdate, 32)

	if err := netlink.LinkSubscribeWithOptions(linkCh, done, netlink.LinkSubscribeOptions{}); err != nil {
		close(done)
		return nil, fmt.Errorf("subscribe link events: %w", err)
	}
	if err := netlink.AddrSubscribeWithOptions(addrCh, done, netlink.AddrSubscribeOptions{}); err != nil {
		close(done)
		return nil, fmt.Errorf("subscribe addr events: %w", err)
	}
	if err := netlink.RouteSubscribeWithOptions(routeCh, done, netlink.RouteSubscribeOptions{}); err != nil {
		close(done)
		return nil, fmt.Errorf("subscribe route events: %w", err)
	}

	// Best-effort nftables multicast event subscription (requires CAP_NET_ADMIN).
	// If unavailable, the control loop still catches drift via its periodic fallback reconcile.
	var nfConn *mnetlink.Conn
	if unix.NFNLGRP_NFTABLES > 0 {
		if c, err := mnetlink.Dial(unix.NETLINK_NETFILTER, &mnetlink.Config{
			Groups: 1 << (unix.NFNLGRP_NFTABLES - 1),
		}); err == nil {
			nfConn = c
		}
	}

	emit := func(ev Event) {
		ev.Timestamp = time.Now()
		select {
		case out <- ev:
		default:
			// Drop if consumer queue is already saturated; level-triggered reconcile will catch up.
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case u, ok := <-linkCh:
				if !ok {
					return
				}
				name := ""
				if u.Link != nil && u.Link.Attrs() != nil {
					name = u.Link.Attrs().Name
				}
				emit(Event{Kind: EventLink, Detail: name})
			case u, ok := <-addrCh:
				if !ok {
					return
				}
				emit(Event{Kind: EventAddr, Detail: u.LinkAddress.String()})
			case u, ok := <-routeCh:
				if !ok {
					return
				}
				dst := "default"
				if u.Dst != nil {
					dst = u.Dst.String()
				}
				emit(Event{Kind: EventRoute, Detail: dst})
			}
		}
	}()

	if nfConn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				msgs, err := nfConn.Receive()
				if err != nil {
					return
				}
				if len(msgs) > 0 {
					emit(Event{Kind: EventFirewall, Urgent: true, Detail: "nftables"})
				}
			}
		}()
	}

	go func() {
		<-ctx.Done()
		close(done)
		if nfConn != nil {
			_ = nfConn.Close()
		}
		wg.Wait()
		close(out)
	}()

	return out, nil
}
