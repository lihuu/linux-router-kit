package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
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
	mu           sync.Mutex
	addr         string
	tlsCfg       *tls.Config
	handler      atomic.Pointer[http.Handler]
	srv          *http.Server
	auxSrvs      []*http.Server
	v6Srvs       []*http.Server
	v6DesiredSig string
	v6BoundSig   string
	v6RetryAfter time.Time
	auth         *webAuth
	stopped      bool
}

func (w *webSupervisor) dispatchHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if h := w.handler.Load(); h != nil {
			(*h).ServeHTTP(rw, r)
			return
		}
		http.Error(rw, "web console unavailable", http.StatusServiceUnavailable)
	})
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
	var v6Addrs []string
	if p.Config.LANIPv6Active() {
		v6Addrs = collectLANIPv6Addrs(p.lan())
	}
	wantV6Sig := strings.Join(v6Addrs, ",")

	if w.srv != nil && w.addr == wantAddr {
		if wantV6Sig == w.v6DesiredSig && (w.v6BoundSig == wantV6Sig || time.Now().Before(w.v6RetryAfter)) {
			return
		}
		// Hot-rebind LAN IPv6 :8443 listeners (e.g., DHCPv6-PD prefix rotation or DAD completion)
		// without interrupting the active IPv4 :8443 / :443 / :80 listeners.
		h := handlerWithAuth(w.auth, webAllowedHostsWithIPv6(ip, v6Addrs)...)
		w.handler.Store(&h)
		w.stopV6Locked()
		v6Srvs, boundV6 := startIPv6WebListenersForAddrs(v6Addrs, w.tlsCfg, w.dispatchHandler())
		w.v6Srvs = v6Srvs
		w.v6DesiredSig = wantV6Sig
		w.v6BoundSig = strings.Join(boundV6, ",")
		if w.v6BoundSig != wantV6Sig {
			w.v6RetryAfter = time.Now().Add(15 * time.Second)
		} else {
			w.v6RetryAfter = time.Time{}
		}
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
	h := handlerWithAuth(w.auth, webAllowedHostsWithIPv6(ip, v6Addrs)...)
	w.handler.Store(&h)
	dispatch := w.dispatchHandler()
	srv := &http.Server{
		Addr:           wantAddr,
		Handler:        dispatch,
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
	w.tlsCfg = tlsCfg
	setDaemonWebAddr(wantAddr)
	fmt.Fprintf(os.Stderr, "daemon web console listening on https://%s/ (and :80 -> :443)\n", wantAddr)

	for _, aux := range []*http.Server{
		startAuxWebServer(net.JoinHostPort(ip, "80"), nil, httpRedirectHandler(ip)),
		startAuxWebServer(net.JoinHostPort(ip, "443"), tlsCfg, dispatch),
	} {
		if aux != nil {
			w.auxSrvs = append(w.auxSrvs, aux)
		}
	}

	if len(v6Addrs) > 0 {
		v6Srvs, boundV6 := startIPv6WebListenersForAddrs(v6Addrs, tlsCfg, dispatch)
		w.v6Srvs = v6Srvs
		w.v6DesiredSig = wantV6Sig
		w.v6BoundSig = strings.Join(boundV6, ",")
		if w.v6BoundSig != wantV6Sig {
			w.v6RetryAfter = time.Now().Add(15 * time.Second)
		} else {
			w.v6RetryAfter = time.Time{}
		}
	} else {
		w.v6DesiredSig = ""
		w.v6BoundSig = ""
		w.v6RetryAfter = time.Time{}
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
			w.tlsCfg = nil
			setDaemonWebAddr("")
		}
		w.mu.Unlock()
	}(srv, ln, wantAddr)

	go func(s *http.Server) {
		<-ctx.Done()
		w.mu.Lock()
		if w.srv == s {
			w.stopLocked()
		}
		w.mu.Unlock()
	}(srv)
}

func (w *webSupervisor) stopV6Locked() {
	for _, s := range w.v6Srvs {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Shutdown(shutCtx)
		cancel()
	}
	w.v6Srvs = nil
	w.v6DesiredSig = ""
	w.v6BoundSig = ""
	w.v6RetryAfter = time.Time{}
}

func (w *webSupervisor) stopLocked() {
	if w.srv != nil {
		s := w.srv
		w.srv = nil
		w.addr = ""
		w.tlsCfg = nil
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
	w.stopV6Locked()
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
