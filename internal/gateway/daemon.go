package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"linux-router-kit/internal/netstate"
)

const daemonService = "linux-router-kit.service"

var (
	newNetstateWatcher         = netstate.NewWatcher
	purgeInboundWANConntrack   = netstate.PurgeInboundWANConntrack
	purgeInboundWANConntrackV6 = netstate.PurgeInboundWANConntrackV6

	daemonRunning atomic.Bool
	daemonStatsMu sync.RWMutex
	daemonStats   DaemonStatus

	daemonWebStopMu sync.Mutex
	daemonWebStopFn func()
)

// DaemonStatus summarizes the live state of the All-in-One router-kit daemon.
type DaemonStatus struct {
	Running          bool   `json:"running"`
	StartedAt        string `json:"started_at,omitempty"`
	ReconcileCount   uint64 `json:"reconcile_count"`
	LastReconcileAt  string `json:"last_reconcile_at,omitempty"`
	LastTrigger      string `json:"last_trigger,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	FirewallRestores uint64 `json:"firewall_restores"`
	ConntrackPurged  uint64 `json:"conntrack_purged"`
	WebAddr          string `json:"web_addr,omitempty"`
}

func currentDaemonStatus() DaemonStatus {
	daemonStatsMu.RLock()
	st := daemonStats
	daemonStatsMu.RUnlock()
	st.Running = daemonRunning.Load()
	return st
}

func recordFirewallRestore(purged uint) {
	daemonStatsMu.Lock()
	daemonStats.FirewallRestores++
	daemonStats.ConntrackPurged += uint64(purged)
	daemonStatsMu.Unlock()
}

func setDaemonWebAddr(addr string) {
	daemonStatsMu.Lock()
	daemonStats.WebAddr = addr
	daemonStatsMu.Unlock()
}

func stopEmbeddedWebIfRunning() {
	daemonWebStopMu.Lock()
	fn := daemonWebStopFn
	daemonWebStopMu.Unlock()
	if fn != nil {
		fn()
	}
}

// ControlLoop drives event-driven reconciliation with debouncing, fast-path
// urgent firewall self-healing, self-suppression, and periodic fallback checks.
type ControlLoop struct {
	ReconcileFn    func(trigger string) error
	Debounce       time.Duration
	UrgentDelay    time.Duration
	SelfSuppress   time.Duration
	FallbackPeriod time.Duration

	mu             sync.Mutex
	lastRunDone    time.Time
	reconcileCount uint64
	lastTrigger    string
	lastErr        string
}

func (c *ControlLoop) defaults() {
	if c.Debounce <= 0 {
		c.Debounce = 250 * time.Millisecond
	}
	if c.UrgentDelay <= 0 {
		c.UrgentDelay = 40 * time.Millisecond
	}
	if c.SelfSuppress <= 0 {
		c.SelfSuppress = 450 * time.Millisecond
	}
	if c.FallbackPeriod <= 0 {
		c.FallbackPeriod = 60 * time.Second
	}
}

func (c *ControlLoop) execute(trigger string) {
	err := c.ReconcileFn(trigger)
	now := time.Now()
	errText := ""
	if err != nil {
		errText = err.Error()
		fmt.Fprintf(os.Stderr, "daemon reconcile (%s): %v\n", trigger, err)
	}
	c.mu.Lock()
	c.lastRunDone = now
	c.reconcileCount++
	c.lastTrigger = trigger
	c.lastErr = errText
	c.mu.Unlock()

	daemonStatsMu.Lock()
	daemonStats.ReconcileCount++
	daemonStats.LastReconcileAt = now.Format(time.RFC3339)
	daemonStats.LastTrigger = trigger
	daemonStats.LastError = errText
	daemonStatsMu.Unlock()
}

// Run executes an initial boot reconcile and then listens to eventCh and fallback ticks until ctx is canceled.
func (c *ControlLoop) Run(ctx context.Context, eventCh <-chan netstate.Event) {
	c.defaults()
	c.execute("boot")

	fallback := time.NewTicker(c.FallbackPeriod)
	defer fallback.Stop()

	var (
		pendingTimer   *time.Timer
		pendingC       <-chan time.Time
		pendingTrigger string
		pendingUrgent  bool
	)
	clearPending := func() {
		if pendingTimer != nil {
			if !pendingTimer.Stop() {
				select {
				case <-pendingTimer.C:
				default:
				}
			}
			pendingTimer = nil
		}
		pendingC = nil
		pendingTrigger = ""
		pendingUrgent = false
	}
	schedule := func(trigger string, urgent bool) {
		delay := c.Debounce
		if urgent {
			delay = c.UrgentDelay
		}
		if pendingTimer != nil {
			// Escalate to urgent if a firewall event arrives while normal debounce is pending.
			if urgent && !pendingUrgent {
				clearPending()
				pendingTrigger = trigger
				pendingUrgent = true
				pendingTimer = time.NewTimer(delay)
				pendingC = pendingTimer.C
			} else if pendingTrigger == "" {
				pendingTrigger = trigger
			}
			return
		}
		pendingTrigger = trigger
		pendingUrgent = urgent
		pendingTimer = time.NewTimer(delay)
		pendingC = pendingTimer.C
	}
	defer clearPending()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-eventCh:
			if !ok {
				eventCh = nil
				continue
			}
			// Suppress self-induced nftables notifications immediately following our own reconcile.
			if ev.Kind == netstate.EventFirewall {
				c.mu.Lock()
				since := time.Since(c.lastRunDone)
				c.mu.Unlock()
				if since >= 0 && since < c.SelfSuppress {
					continue
				}
			}
			trigger := string(ev.Kind)
			if ev.Detail != "" {
				trigger += ":" + ev.Detail
			}
			schedule(trigger, ev.Urgent)
		case <-pendingC:
			tr := pendingTrigger
			clearPending()
			c.execute(tr)
		case <-fallback.C:
			clearPending()
			c.execute("timer")
		}
	}
}

type webSupervisor struct {
	mu      sync.Mutex
	addr    string
	srv     *http.Server
	auxSrvs []*http.Server
	auth    *webAuth
	stopped bool
}

func (w *webSupervisor) ensure(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	p, ip, err := webPlan()
	if err != nil {
		// Host not yet configured in router mode; stop listener if previously active.
		w.stopLocked()
		return
	}
	if !filesExist(webdir+"/lan.crt", webdir+"/lan.key") {
		return
	}
	if checkGuard(p) != nil {
		return
	}
	wantAddr := net.JoinHostPort(ip, "8443")
	if w.srv != nil && w.addr == wantAddr {
		return
	}
	w.stopLocked()

	tlsCfg, err := loadWebTLSConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon web tls %s: %v (will retry)\n", wantAddr, err)
		return
	}
	if w.auth == nil {
		w.auth = &webAuth{credFile: webCredFile, tokFile: webdir + "/token"}
	}
	h := handlerWithAuth(w.auth, webAllowedHosts(ip)...)
	srv := &http.Server{
		Addr:           wantAddr,
		Handler:        h,
		ReadTimeout:    8 * time.Second,
		WriteTimeout:   100 * time.Second,
		IdleTimeout:    20 * time.Second,
		MaxHeaderBytes: 8192,
		TLSConfig:      tlsCfg,
	}
	ln, err := net.Listen("tcp", wantAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon web listen %s: %v (will retry)\n", wantAddr, err)
		return
	}
	w.srv = srv
	w.addr = wantAddr
	setDaemonWebAddr(wantAddr)
	fmt.Fprintf(os.Stderr, "daemon web console listening on https://%s/ (and :80 -> :443)\n", wantAddr)

	for _, aux := range []*http.Server{
		startAuxWebServer(net.JoinHostPort(ip, "80"), nil, httpRedirectHandler(ip)),
		startAuxWebServer(net.JoinHostPort(ip, "443"), tlsCfg, h),
	} {
		if aux != nil {
			w.auxSrvs = append(w.auxSrvs, aux)
		}
	}

	go func(s *http.Server, l net.Listener, a string) {
		err := s.ServeTLS(l, "", "")
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "daemon web server %s exited: %v\n", a, err)
		}
		w.mu.Lock()
		if w.srv == s {
			w.srv = nil
			w.addr = ""
			setDaemonWebAddr("")
		}
		w.mu.Unlock()
	}(srv, ln, wantAddr)

	go func(s *http.Server, auxList []*http.Server) {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Shutdown(shutCtx)
		for _, aux := range auxList {
			_ = aux.Shutdown(shutCtx)
		}
		cancel()
	}(srv, append([]*http.Server(nil), w.auxSrvs...))
}

func (w *webSupervisor) stopLocked() {
	if w.srv != nil {
		s := w.srv
		w.srv = nil
		w.addr = ""
		setDaemonWebAddr("")
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Shutdown(shutCtx)
		cancel()
	}
	for _, aux := range w.auxSrvs {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = aux.Shutdown(shutCtx)
		cancel()
	}
	w.auxSrvs = nil
}

func (w *webSupervisor) shutdown() {
	w.mu.Lock()
	w.stopped = true
	w.stopLocked()
	w.mu.Unlock()
}

// runDaemon starts the unified All-in-One router-kit daemon:
//  1. 2s Netlink telemetry sampler (shared in-memory with Web UI)
//  2. Embedded :8443 HTTPS Web UI supervisor (hot-rebinds if LAN IP changes)
//  3. Event-driven Netlink + SIGHUP + 60s fallback reconciler
func runDaemon() error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	daemonRunning.Store(true)
	daemonStatsMu.Lock()
	daemonStats = DaemonStatus{
		Running:   true,
		StartedAt: time.Now().Format(time.RFC3339),
	}
	daemonStatsMu.Unlock()
	defer func() {
		daemonRunning.Store(false)
		setDaemonWebAddr("")
	}()

	// 1. Start background Netlink telemetry sampler and read-only service health probe.
	startWebSampler(ctx)
	defer setWebSampler(nil)
	startDaemonHealthProbe(ctx)

	// 2. Prepare embedded Web UI supervisor (lockdown can shut it down cleanly without self-deadlock).
	webSup := &webSupervisor{}
	daemonWebStopMu.Lock()
	daemonWebStopFn = webSup.shutdown
	daemonWebStopMu.Unlock()
	defer func() {
		daemonWebStopMu.Lock()
		daemonWebStopFn = nil
		daemonWebStopMu.Unlock()
		webSup.shutdown()
	}()

	// 3. Merge kernel Netlink events + SIGHUP into one event stream.
	merged := make(chan netstate.Event, 64)
	if watchCh, err := newNetstateWatcher().Watch(ctx); err == nil {
		go func() {
			for ev := range watchCh {
				select {
				case merged <- ev:
				default:
				}
			}
		}()
	} else {
		fmt.Fprintf(os.Stderr, "daemon netlink watcher unavailable (%v); using SIGHUP + fallback timer\n", err)
	}

	hupCh := make(chan os.Signal, 4)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				select {
				case merged <- netstate.Event{Kind: netstate.EventSignal, Detail: "SIGHUP", Timestamp: time.Now()}:
				default:
				}
			}
		}
	}()

	// Keep Web listener synced if certs or LAN IP appear asynchronously (e.g. after bootstrap).
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				webSup.ensure(ctx)
			}
		}
	}()

	loop := &ControlLoop{
		ReconcileFn: func(trigger string) error {
			var err error
			if trigger == "boot" {
				// On boot, run online() first to establish forwarding/DHCP/PPPoE cleanly;
				// fall back to reconcile() if online() reports nothing to do or transient PPPoE offline.
				if onlineErr := online(); onlineErr != nil {
					err = reconcile()
					if err == nil {
						fmt.Fprintf(os.Stderr, "daemon boot online note: %v (reconciled cleanly)\n", onlineErr)
					}
				}
			} else {
				err = reconcile()
			}
			webSup.ensure(ctx)
			return err
		},
	}
	loop.Run(ctx, merged)
	return nil
}
