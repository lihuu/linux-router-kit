package netstate

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

const (
	DefaultSampleInterval = 2 * time.Second
	MaxHistory2sPoints    = 300  // 10 minutes at 2s granularity
	MaxHistory1mPoints    = 1440 // 24 hours at 1m granularity
)

type minuteBucket struct {
	minuteMs     int64
	count        int
	wanRxSum     float64
	wanTxSum     float64
	wanRxPeak    float64
	wanTxPeak    float64
	lanRxSum     float64
	lanTxSum     float64
	conntrackMax int
}

func (b minuteBucket) toPoint() MinuteRatePoint {
	n := float64(b.count)
	if n < 1 {
		n = 1
	}
	return MinuteRatePoint{
		TsMs:         b.minuteMs,
		WanRxBps:     b.wanRxSum / n,
		WanTxBps:     b.wanTxSum / n,
		WanRxPeakBps: b.wanRxPeak,
		WanTxPeakBps: b.wanTxPeak,
		LanRxBps:     b.lanRxSum / n,
		LanTxBps:     b.lanTxSum / n,
		ConntrackMax: b.conntrackMax,
	}
}

type byteBaseline struct {
	rx uint64
	tx uint64
}

// Sampler periodically reads kernel network state via Reader, computes
// instantaneous rates without negative counter-reset spikes, and retains
// bounded in-memory 2s (10m) and 1m (24h) ring buffers.
type Sampler struct {
	reader   Reader
	targetFn func() Target
	interval time.Duration
	nowFn    func() time.Time

	mu          sync.RWMutex
	ready       bool
	lastSample  time.Time
	lastTarget  Target
	latestSnap  Snapshot
	latestRate  LiveRate
	ifacePrev   map[string]byteBaseline
	clientPrev  map[string]byteBaseline
	clientRates map[string]ClientRate
	history2s   []RatePoint
	history1m   []minuteBucket
	lastErr     error
}

// NewSampler constructs a Sampler. If interval <= 0, DefaultSampleInterval (2s) is used.
func NewSampler(reader Reader, targetFn func() Target, interval time.Duration) *Sampler {
	if interval <= 0 {
		interval = DefaultSampleInterval
	}
	return &Sampler{
		reader:      reader,
		targetFn:    targetFn,
		interval:    interval,
		nowFn:       time.Now,
		ifacePrev:   map[string]byteBaseline{},
		clientPrev:  map[string]byteBaseline{},
		clientRates: map[string]ClientRate{},
	}
}

// Start launches the periodic sampling goroutine until ctx is canceled.
// It performs one immediate initial sample synchronously before returning.
func (s *Sampler) Start(ctx context.Context) {
	_ = s.SampleOnce(ctx)
	go func() {
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.SampleOnce(ctx)
			}
		}
	}()
}

// SampleOnce triggers one read from the underlying Reader and updates rates and ring buffers.
func (s *Sampler) SampleOnce(ctx context.Context) error {
	var tgt Target
	if s.targetFn != nil {
		tgt = s.targetFn()
	}
	var opts ReadOptions
	opts.LanIf = tgt.LanIf
	if tgt.LanCIDR != "" {
		if pfx, err := netip.ParsePrefix(tgt.LanCIDR); err == nil {
			opts.LanPrefix = pfx.Masked()
		}
	}
	readCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	snap, err := s.reader.Read(readCtx, opts)
	cancel()
	if err != nil {
		s.mu.Lock()
		s.lastErr = err
		s.mu.Unlock()
		return err
	}
	now := snap.Timestamp
	if now.IsZero() {
		now = s.nowFn()
		snap.Timestamp = now
	}
	s.record(snap, tgt, now)
	return nil
}

func safeRate(curr, prev uint64, dtSec float64) float64 {
	if dtSec <= 0 || curr < prev {
		return 0
	}
	return float64(curr-prev) / dtSec
}

func (s *Sampler) record(snap Snapshot, tgt Target, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dtSec := 0.0
	if !s.lastSample.IsZero() {
		if d := now.Sub(s.lastSample).Seconds(); d > 0 {
			dtSec = d
		}
	}

	nextIfacePrev := make(map[string]byteBaseline, len(snap.Links))
	linksCopy := make([]LinkState, len(snap.Links))
	var wanRx, wanTx, lanRx, lanTx float64
	for i, l := range snap.Links {
		cp := l
		if len(l.Addresses) > 0 {
			cp.Addresses = append([]string(nil), l.Addresses...)
		}
		if prev, ok := s.ifacePrev[l.Name]; ok && dtSec > 0 {
			cp.RxBps = safeRate(l.RxBytes, prev.rx, dtSec)
			cp.TxBps = safeRate(l.TxBytes, prev.tx, dtSec)
		}
		nextIfacePrev[l.Name] = byteBaseline{rx: l.RxBytes, tx: l.TxBytes}
		linksCopy[i] = cp
		if tgt.WanIf != "" && l.Name == tgt.WanIf {
			wanRx = cp.RxBps
			wanTx = cp.TxBps
		}
		if tgt.LanIf != "" && l.Name == tgt.LanIf {
			lanRx = cp.RxBps
			lanTx = cp.TxBps
		}
	}
	snap.Links = linksCopy

	// Per-client rates from nftables client_down/client_down6 (rx) and client_up/client_up6 (tx).
	clientTotals := map[string]byteBaseline{}
	for ip, c := range snap.ClientUp {
		b := clientTotals[ip]
		b.tx = c.Bytes
		clientTotals[ip] = b
	}
	for ip, c := range snap.ClientDown {
		b := clientTotals[ip]
		b.rx = c.Bytes
		clientTotals[ip] = b
	}
	for ip, c := range snap.ClientUp6 {
		b := clientTotals[ip]
		b.tx = c.Bytes
		clientTotals[ip] = b
	}
	for ip, c := range snap.ClientDown6 {
		b := clientTotals[ip]
		b.rx = c.Bytes
		clientTotals[ip] = b
	}
	nextClientPrev := make(map[string]byteBaseline, len(clientTotals))
	nextClientRates := make(map[string]ClientRate, len(clientTotals))
	for ip, curr := range clientTotals {
		var rate ClientRate
		if prev, ok := s.clientPrev[ip]; ok && dtSec > 0 {
			rate.RxBps = safeRate(curr.rx, prev.rx, dtSec)
			rate.TxBps = safeRate(curr.tx, prev.tx, dtSec)
		}
		nextClientPrev[ip] = curr
		nextClientRates[ip] = rate
	}

	s.ifacePrev = nextIfacePrev
	s.clientPrev = nextClientPrev
	s.clientRates = nextClientRates
	s.latestSnap = snap
	s.lastTarget = tgt
	s.latestRate = LiveRate{
		WanIf:    tgt.WanIf,
		LanIf:    tgt.LanIf,
		WanRxBps: wanRx,
		WanTxBps: wanTx,
		LanRxBps: lanRx,
		LanTxBps: lanTx,
	}

	// Only push into rate history once we have a valid baseline delta (or push 0 on very first tick so charts have an initial anchor).
	pt := RatePoint{
		TsMs:      now.UnixMilli(),
		WanRxBps:  wanRx,
		WanTxBps:  wanTx,
		LanRxBps:  lanRx,
		LanTxBps:  lanTx,
		Conntrack: snap.Conntrack.Count,
	}
	s.history2s = append(s.history2s, pt)
	if len(s.history2s) > MaxHistory2sPoints {
		s.history2s = append([]RatePoint(nil), s.history2s[len(s.history2s)-MaxHistory2sPoints:]...)
	}

	minMs := now.Truncate(time.Minute).UnixMilli()
	if n := len(s.history1m); n > 0 && s.history1m[n-1].minuteMs == minMs {
		b := &s.history1m[n-1]
		b.count++
		b.wanRxSum += wanRx
		b.wanTxSum += wanTx
		if wanRx > b.wanRxPeak {
			b.wanRxPeak = wanRx
		}
		if wanTx > b.wanTxPeak {
			b.wanTxPeak = wanTx
		}
		b.lanRxSum += lanRx
		b.lanTxSum += lanTx
		if snap.Conntrack.Count > b.conntrackMax {
			b.conntrackMax = snap.Conntrack.Count
		}
	} else {
		s.history1m = append(s.history1m, minuteBucket{
			minuteMs:     minMs,
			count:        1,
			wanRxSum:     wanRx,
			wanTxSum:     wanTx,
			wanRxPeak:    wanRx,
			wanTxPeak:    wanTx,
			lanRxSum:     lanRx,
			lanTxSum:     lanTx,
			conntrackMax: snap.Conntrack.Count,
		})
		if len(s.history1m) > MaxHistory1mPoints {
			s.history1m = append([]minuteBucket(nil), s.history1m[len(s.history1m)-MaxHistory1mPoints:]...)
		}
	}

	s.lastSample = now
	s.ready = true
	s.lastErr = nil
}

// Telemetry returns a deep-copied, race-free view of the latest sample and history buffers.
func (s *Sampler) Telemetry() Telemetry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := cloneSnapshot(s.latestSnap)
	rates := make(map[string]ClientRate, len(s.clientRates))
	for k, v := range s.clientRates {
		rates[k] = v
	}
	h2 := append([]RatePoint(nil), s.history2s...)
	h1 := make([]MinuteRatePoint, len(s.history1m))
	for i, b := range s.history1m {
		h1[i] = b.toPoint()
	}
	return Telemetry{
		Timestamp:   s.lastSample,
		Ready:       s.ready,
		Snapshot:    snap,
		Target:      s.lastTarget,
		LiveRate:    s.latestRate,
		ClientRates: rates,
		History2s:   h2,
		History1m:   h1,
	}
}

// LastError returns the most recent read error, if any.
func (s *Sampler) LastError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastErr
}

func cloneSnapshot(in Snapshot) Snapshot {
	out := in
	if len(in.Links) > 0 {
		out.Links = make([]LinkState, len(in.Links))
		for i, l := range in.Links {
			cp := l
			if len(l.Addresses) > 0 {
				cp.Addresses = append([]string(nil), l.Addresses...)
			}
			out.Links[i] = cp
		}
	}
	if len(in.Routes) > 0 {
		out.Routes = append([]RouteState(nil), in.Routes...)
	}
	if len(in.Neighbors) > 0 {
		out.Neighbors = append([]NeighborState(nil), in.Neighbors...)
	}
	if len(in.ClientUp) > 0 {
		out.ClientUp = make(map[string]CounterPair, len(in.ClientUp))
		for k, v := range in.ClientUp {
			out.ClientUp[k] = v
		}
	}
	if len(in.ClientDown) > 0 {
		out.ClientDown = make(map[string]CounterPair, len(in.ClientDown))
		for k, v := range in.ClientDown {
			out.ClientDown[k] = v
		}
	}
	if len(in.ClientUp6) > 0 {
		out.ClientUp6 = make(map[string]CounterPair, len(in.ClientUp6))
		for k, v := range in.ClientUp6 {
			out.ClientUp6[k] = v
		}
	}
	if len(in.ClientDown6) > 0 {
		out.ClientDown6 = make(map[string]CounterPair, len(in.ClientDown6))
		for k, v := range in.ClientDown6 {
			out.ClientDown6[k] = v
		}
	}
	if len(in.PortForwardCounters) > 0 {
		out.PortForwardCounters = make(map[string][2]uint64, len(in.PortForwardCounters))
		for k, v := range in.PortForwardCounters {
			out.PortForwardCounters[k] = v
		}
	}
	if len(in.Conntrack.ByIP) > 0 {
		out.Conntrack.ByIP = make(map[string]ClientConnCount, len(in.Conntrack.ByIP))
		for k, v := range in.Conntrack.ByIP {
			out.Conntrack.ByIP[k] = v
		}
	}
	return out
}
