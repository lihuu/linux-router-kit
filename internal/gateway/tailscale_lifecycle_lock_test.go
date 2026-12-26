package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

// lockedTestRuntime keeps the transaction journal logic real (file snapshots,
// transitions, pending state) without touching systemd/netplan/nftables.
type lockedTestRuntime struct{}

func (lockedTestRuntime) Check(nettxn.Snapshot) error { return nil }
func (lockedTestRuntime) Arm(string, time.Time) error { return nil }
func (lockedTestRuntime) Activate() error             { return nil }
func (lockedTestRuntime) Verify() error               { return nil }
func (lockedTestRuntime) Restore() error              { return nil }

func encodeManagedPlanForTest(p Plan) (nettxn.File, error) {
	inv := router.Inventory{ListenersVerified: true, L2IsolationConfirmed: true}
	for name, mac := range p.Config.ExpectedMAC {
		inv.Interfaces = append(inv.Interfaces, router.Interface{Name: name, MAC: mac, Ownership: "managed"})
	}
	return encode(p, inv)
}

func tailscaleLifecyclePlan(tsEnabled, tsManagement bool) Plan {
	return Plan{Config: router.Config{
		WAN: router.WAN{Interface: "wan0", Mode: "dhcp"},
		LAN: router.LAN{
			Interfaces:          []string{"lan0"},
			AddressCIDR:         "192.168.2.1/24",
			DHCPStart:           "192.168.2.100",
			DHCPEnd:             "192.168.2.199",
			TailscaleManagement: tsManagement,
		},
		ExpectedMAC: map[string]string{
			"wan0": "02:00:00:00:00:01",
			"lan0": "02:00:00:00:00:02",
		},
		Tailscale: &router.TailscaleConfig{Enabled: tsEnabled, AllowWANDirect: true},
	}}
}

func tailscaleLifecyclePlanWithoutSection() Plan {
	p := tailscaleLifecyclePlan(false, false)
	p.Config.Tailscale = nil
	return p
}

type tailscaleLockFixture struct {
	t             *testing.T
	store         nettxn.Store
	mu            sync.Mutex
	calls         []string
	aptCalled     bool
	removeCalled  bool
	unitEnabled   bool
	unitActive    bool
	commitEntered int
}

func (f *tailscaleLockFixture) recordCall(format string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, format)
}

func (f *tailscaleLockFixture) snapshotCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func newTailscaleLockFixture(t *testing.T) *tailscaleLockFixture {
	t.Helper()
	origStore := store
	origConsumers := componentConsumersFile
	origOwnership := componentOwnershipFile
	origMatches := sysMatches
	origPrepare := prepareDirectCommit
	origRuntimes := directCommitRuntimes
	origTSInstalled := tsInstalled
	origTSUnitEnabled := tsUnitEnabled
	origTSUnitActive := tsUnitActive
	origTSRunTimeout := tsRunTimeout
	origTSDo := tsDo
	origAptRemove := componentAptRemove
	origRemove := componentRemove
	origRemoveAll := componentRemoveAll
	t.Cleanup(func() {
		store = origStore
		componentConsumersFile = origConsumers
		componentOwnershipFile = origOwnership
		sysMatches = origMatches
		prepareDirectCommit = origPrepare
		directCommitRuntimes = origRuntimes
		tsInstalled = origTSInstalled
		tsUnitEnabled = origTSUnitEnabled
		tsUnitActive = origTSUnitActive
		tsRunTimeout = origTSRunTimeout
		tsDo = origTSDo
		componentAptRemove = origAptRemove
		componentRemove = origRemove
		componentRemoveAll = origRemoveAll
	})

	dir := t.TempDir()
	f := &tailscaleLockFixture{t: t}
	f.store = nettxn.Store{
		Netplan: filepath.Join(dir, "netplan"),
		State:   filepath.Join(dir, "state"),
	}
	if err := os.MkdirAll(f.store.Netplan, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.store.State, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.store.State, 0700); err != nil {
		t.Fatal(err)
	}
	store = f.store
	componentConsumersFile = filepath.Join(dir, "component-consumers.json")
	componentOwnershipFile = filepath.Join(dir, "component-ownership.json")
	sysMatches = func(router.Config) error { return nil }

	// Real store snapshot + journal transition logic, fake system runtime.
	prepareDirectCommit = func(next Plan) (Preview, error) {
		f.mu.Lock()
		f.commitEntered++
		f.mu.Unlock()
		before, err := f.store.Snapshot()
		if err != nil {
			return Preview{}, err
		}
		afterFile, err := encodeManagedPlanForTest(next)
		if err != nil {
			return Preview{}, err
		}
		return Preview{
			Before: before,
			After:  nettxn.Snapshot{nettxn.Managed: afterFile},
			Plan:   next,
		}, nil
	}
	directCommitRuntimes = func(Preview) (nettxn.Runtime, nettxn.Runtime) {
		return lockedTestRuntime{}, lockedTestRuntime{}
	}

	tsInstalled = func() bool { return true }
	tsUnitEnabled = func(string) bool { return f.unitEnabled }
	tsUnitActive = func(string) bool { return f.unitActive }
	tsRunTimeout = func(_ time.Duration, _ string, name string, args ...string) (string, error) {
		if name == "tailscale" && len(args) > 0 {
			switch args[0] {
			case "debug":
				return `{"AdvertiseRoutes":[]}`, nil
			case "status":
				return `{"BackendState":"Running"}`, nil
			}
		}
		return "", nil
	}
	tsDo = func(name string, args ...string) error {
		f.recordCall(name + " " + strings.Join(args, " "))
		return nil
	}
	componentAptRemove = func(string) error {
		f.mu.Lock()
		f.aptCalled = true
		f.mu.Unlock()
		return nil
	}
	componentRemove = func(string) error {
		f.mu.Lock()
		f.removeCalled = true
		f.mu.Unlock()
		return nil
	}
	componentRemoveAll = func(string) error {
		f.mu.Lock()
		f.removeCalled = true
		f.mu.Unlock()
		return nil
	}
	return f
}

func (f *tailscaleLockFixture) writeJournal(current, pendingAfter nettxn.Snapshot) {
	f.t.Helper()
	doc := map[string]any{
		"Original": current,
		"Current":  current,
	}
	if pendingAfter != nil {
		doc["Pending"] = map[string]any{
			"ID":       "txn-test",
			"Deadline": time.Now().Add(time.Hour),
			"Before":   current,
			"After":    pendingAfter,
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.store.State, "journal.json"), raw, 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *tailscaleLockFixture) writeLiveManaged(file nettxn.File) {
	f.t.Helper()
	path := filepath.Join(f.store.Netplan, nettxn.Managed)
	if err := os.WriteFile(path, file.Data, file.Mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(path, file.Mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *tailscaleLockFixture) setCommitted(p Plan) nettxn.File {
	f.t.Helper()
	file, err := encodeManagedPlanForTest(p)
	if err != nil {
		f.t.Fatal(err)
	}
	f.writeLiveManaged(file)
	f.writeJournal(nettxn.Snapshot{nettxn.Managed: file}, nil)
	return file
}

func (f *tailscaleLockFixture) setPending(beforePlan, afterPlan Plan) {
	f.t.Helper()
	beforeFile, err := encodeManagedPlanForTest(beforePlan)
	if err != nil {
		f.t.Fatal(err)
	}
	afterFile, err := encodeManagedPlanForTest(afterPlan)
	if err != nil {
		f.t.Fatal(err)
	}
	// Inspect validates the live Netplan files against the pending "after" snapshot.
	f.writeLiveManaged(afterFile)
	f.writeJournal(
		nettxn.Snapshot{nettxn.Managed: beforeFile},
		nettxn.Snapshot{nettxn.Managed: afterFile},
	)
}

func (f *tailscaleLockFixture) readCurrentPlan() Plan {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.store.Netplan, nettxn.Managed))
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := decode(nettxn.File{Data: raw, Mode: 0600})
	if err != nil {
		f.t.Fatalf("decode current managed plan: %v", err)
	}
	return p
}

func (f *tailscaleLockFixture) assertLocksReleased() {
	f.t.Helper()
	storeDone := make(chan error, 1)
	go func() {
		storeDone <- f.store.Inspect(func(nettxn.Snapshot, bool) error { return nil })
	}()
	select {
	case err := <-storeDone:
		// A deliberate drift fixture makes Inspect report ErrConflict after it
		// has acquired and released the lock; any other failure is unexpected.
		if err != nil && !errors.Is(err, nettxn.ErrConflict) {
			f.t.Fatalf("store lock not released cleanly: %v", err)
		}
	case <-time.After(2 * time.Second):
		f.t.Fatal("store lock was not released after component operation")
	}

	componentDone := make(chan error, 1)
	go func() {
		componentDone <- withComponentLock(func() error { return nil })
	}()
	select {
	case err := <-componentDone:
		if err != nil {
			f.t.Fatalf("component lock not released cleanly: %v", err)
		}
	case <-time.After(2 * time.Second):
		f.t.Fatal("component lock was not released after component operation")
	}
}

func runWithLockTimeout(t *testing.T, label string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatalf("%s blocked: reentrant exclusive lock or unreleased lock", label)
		return nil
	}
}

func consumerState(unit, consumer string) string {
	for _, c := range unitConsumers(unit, []string{consumer}, nil) {
		if c.Name == consumer {
			return c.State
		}
	}
	return ""
}

func TestTailscaleComponentLifecycleNoLockReentrancy(t *testing.T) {
	t.Run("enable", func(t *testing.T) {
		f := newTailscaleLockFixture(t)
		f.setCommitted(tailscaleLifecyclePlanWithoutSection())
		var out bytes.Buffer
		if err := runWithLockTimeout(t, "components enable tailscale", func() error {
			return enableComponent("tailscale", &out)
		}); err != nil {
			t.Fatalf("enable tailscale failed: %v", err)
		}
		calls := strings.Join(f.snapshotCalls(), "\n")
		if !strings.Contains(calls, "systemctl enable tailscaled.service") ||
			!strings.Contains(calls, "systemctl start tailscaled.service") {
			t.Fatalf("expected tailscale enable/start calls, got:\n%s", calls)
		}
		plan := f.readCurrentPlan()
		if plan.Config.Tailscale == nil || !plan.Config.Tailscale.Enabled {
			t.Fatalf("plan did not persist tailscale enabled state: %+v", plan.Config.Tailscale)
		}
		if state := consumerState(tailscaleUnit, "external-integration"); state != "requested" {
			t.Fatalf("expected external-integration demand requested, got %q", state)
		}
		if !strings.Contains(out.String(), "tailscale enabled") {
			t.Fatalf("unexpected enable output: %q", out.String())
		}
		f.assertLocksReleased()
	})

	t.Run("disable", func(t *testing.T) {
		f := newTailscaleLockFixture(t)
		f.unitEnabled, f.unitActive = true, true
		f.setCommitted(tailscaleLifecyclePlan(true, true))
		var out bytes.Buffer
		if err := runWithLockTimeout(t, "components disable tailscale", func() error {
			return disableComponent("tailscale", &out)
		}); err != nil {
			t.Fatalf("disable tailscale failed: %v", err)
		}
		calls := strings.Join(f.snapshotCalls(), "\n")
		if !strings.Contains(calls, "systemctl stop tailscaled.service") ||
			!strings.Contains(calls, "systemctl disable tailscaled.service") {
			t.Fatalf("expected tailscale stop/disable calls, got:\n%s", calls)
		}
		plan := f.readCurrentPlan()
		if plan.Config.Tailscale == nil || plan.Config.Tailscale.Enabled {
			t.Fatalf("plan did not persist tailscale disabled state: %+v", plan.Config.Tailscale)
		}
		if plan.Config.LAN.TailscaleManagement {
			t.Fatal("plan did not clear TailscaleManagement on disable")
		}
		if state := consumerState(tailscaleUnit, "external-integration"); state != "none" {
			t.Fatalf("expected external-integration demand none, got %q", state)
		}
		f.assertLocksReleased()
	})

	t.Run("remove", func(t *testing.T) {
		f := newTailscaleLockFixture(t)
		f.unitEnabled, f.unitActive = true, true
		f.setCommitted(tailscaleLifecyclePlan(true, true))
		if err := recordComponentOwnership("tailscale", componentOwnershipEntry{
			Ownership:   "router-kit",
			InstalledAt: time.Now().UTC().Format(time.RFC3339),
			Source:      "apt:pkgs.tailscale.com",
			Package:     "tailscale",
		}); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runWithLockTimeout(t, "components remove tailscale", func() error {
			return removeComponent("tailscale", false, &out)
		}); err != nil {
			t.Fatalf("remove tailscale failed: %v", err)
		}
		if !f.aptCalled {
			t.Fatal("expected tailscale package removal after disable")
		}
		if f.removeCalled {
			t.Fatal("tailscale remove must not delete generic managed files/dirs")
		}
		if m, _, err := loadComponentOwnershipLocked(); err != nil {
			t.Fatalf("load ownership manifest after tailscale remove: %v", err)
		} else if _, exists := m["tailscale"]; exists {
			t.Fatalf("expected tailscale ownership cleared after remove, got %+v", m)
		}
		calls := strings.Join(f.snapshotCalls(), "\n")
		if !strings.Contains(calls, "systemctl stop tailscaled.service") ||
			!strings.Contains(calls, "systemctl disable tailscaled.service") {
			t.Fatalf("expected tailscale stop/disable before removal, got:\n%s", calls)
		}
		plan := f.readCurrentPlan()
		if plan.Config.Tailscale == nil || plan.Config.Tailscale.Enabled {
			t.Fatalf("plan did not persist tailscale disabled state before removal: %+v", plan.Config.Tailscale)
		}
		if state := consumerState(tailscaleUnit, "external-integration"); state != "none" {
			t.Fatalf("expected external-integration demand cleared on removal, got %q", state)
		}
		f.assertLocksReleased()
	})
}

func TestTailscaleComponentPendingRejectedWithoutSideEffects(t *testing.T) {
	f := newTailscaleLockFixture(t)
	f.setPending(tailscaleLifecyclePlanWithoutSection(), tailscaleLifecyclePlan(true, false))
	journalBefore, err := os.ReadFile(filepath.Join(f.store.State, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	managedBefore, err := os.ReadFile(filepath.Join(f.store.Netplan, nettxn.Managed))
	if err != nil {
		t.Fatal(err)
	}

	actions := []struct {
		name string
		fn   func() error
	}{
		{"enable", func() error { return enableComponent("tailscale", io.Discard) }},
		{"disable", func() error { return disableComponent("tailscale", io.Discard) }},
		{"remove", func() error { return removeComponent("tailscale", true, io.Discard) }},
		{"tailscale-command-enable", func() error { _, err := setTailscaleComponentState(true); return err }},
		{"tailscale-command-disable", func() error { _, err := setTailscaleComponentState(false); return err }},
	}
	for _, action := range actions {
		err := runWithLockTimeout(t, action.name, action.fn)
		if err == nil || !strings.Contains(err.Error(), "pending network transaction") {
			t.Fatalf("%s: expected pending network transaction rejection, got %v", action.name, err)
		}
	}
	if calls := f.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("pending rejection must not invoke system commands, got %v", calls)
	}
	if f.aptCalled || f.removeCalled {
		t.Fatalf("pending rejection had destructive side effects: apt=%t remove=%t", f.aptCalled, f.removeCalled)
	}
	if _, err := os.Stat(componentConsumersFile); !os.IsNotExist(err) {
		t.Fatalf("pending rejection must not mutate consumer registry (err=%v)", err)
	}
	if _, err := os.Stat(componentOwnershipFile); !os.IsNotExist(err) {
		t.Fatalf("pending rejection must not mutate ownership manifest (err=%v)", err)
	}
	journalAfter, err := os.ReadFile(filepath.Join(f.store.State, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(journalBefore, journalAfter) {
		t.Fatal("pending rejection modified journal")
	}
	managedAfter, err := os.ReadFile(filepath.Join(f.store.Netplan, nettxn.Managed))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(managedBefore, managedAfter) {
		t.Fatal("pending rejection modified managed Netplan")
	}
	f.assertLocksReleased()
}

func TestTailscaleComponentConsistencyAndOwnershipGuards(t *testing.T) {
	t.Run("transaction-drift-rejected", func(t *testing.T) {
		f := newTailscaleLockFixture(t)
		committed := f.setCommitted(tailscaleLifecyclePlanWithoutSection())
		drifted, err := encodeManagedPlanForTest(tailscaleLifecyclePlan(true, false))
		if err != nil {
			t.Fatal(err)
		}
		f.writeLiveManaged(drifted)
		if err := runWithLockTimeout(t, "enable with drifted Netplan", func() error {
			return enableComponent("tailscale", io.Discard)
		}); err == nil || !strings.Contains(err.Error(), nettxn.ErrConflict.Error()) {
			t.Fatalf("expected transaction drift conflict, got %v", err)
		}
		if calls := f.snapshotCalls(); len(calls) != 0 {
			t.Fatalf("drift rejection must not touch services, got %v", calls)
		}
		if _, err := os.Stat(componentConsumersFile); !os.IsNotExist(err) {
			t.Fatalf("drift rejection must not mutate consumer registry (err=%v)", err)
		}
		current, err := os.ReadFile(filepath.Join(f.store.Netplan, nettxn.Managed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(current, drifted.Data) || bytes.Equal(current, committed.Data) {
			t.Fatal("drift rejection modified live Netplan")
		}
		f.assertLocksReleased()
	})

	t.Run("managed-file-without-journal-is-unowned", func(t *testing.T) {
		f := newTailscaleLockFixture(t)
		file, err := encodeManagedPlanForTest(tailscaleLifecyclePlanWithoutSection())
		if err != nil {
			t.Fatal(err)
		}
		f.writeLiveManaged(file)
		if err := runWithLockTimeout(t, "enable on unowned managed file", func() error {
			return enableComponent("tailscale", io.Discard)
		}); err == nil || !strings.Contains(err.Error(), "unowned project file") {
			t.Fatalf("expected unowned project file refusal, got %v", err)
		}
		current, err := os.ReadFile(filepath.Join(f.store.Netplan, nettxn.Managed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(current, file.Data) {
			t.Fatal("unowned refusal modified managed Netplan")
		}
		if _, err := os.Stat(filepath.Join(f.store.State, "journal.json")); !os.IsNotExist(err) {
			t.Fatalf("unowned refusal must not create journal (err=%v)", err)
		}
		if _, err := os.Stat(componentConsumersFile); !os.IsNotExist(err) {
			t.Fatalf("unowned refusal must not mutate consumer registry (err=%v)", err)
		}
		f.assertLocksReleased()
	})

	t.Run("unconfigured-host-not-claimed", func(t *testing.T) {
		f := newTailscaleLockFixture(t)
		if err := runWithLockTimeout(t, "enable on unconfigured host", func() error {
			return enableComponent("tailscale", io.Discard)
		}); err != nil {
			t.Fatalf("enable tailscale on unconfigured host failed: %v", err)
		}
		entries, err := os.ReadDir(f.store.Netplan)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("unconfigured host must not gain Netplan ownership: %v", entries)
		}
		if _, err := os.Stat(filepath.Join(f.store.State, "journal.json")); !os.IsNotExist(err) {
			t.Fatalf("unconfigured host must not gain a journal (err=%v)", err)
		}
		if state := consumerState(tailscaleUnit, "external-integration"); state != "requested" {
			t.Fatalf("expected consumer demand recorded, got %q", state)
		}
		f.assertLocksReleased()
	})
}

func TestTailscaleComponentLocksReleasedUnderConcurrency(t *testing.T) {
	f := newTailscaleLockFixture(t)
	f.setCommitted(tailscaleLifecyclePlanWithoutSection())

	const workers = 3
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			switch i {
			case 1:
				_, err := setTailscaleComponentState(true)
				errs <- err
			default:
				errs <- enableComponent("tailscale", io.Discard)
			}
		}(i)
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent tailscale component operations deadlocked or leaked locks")
	}
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent tailscale operation failed: %v", err)
		}
	}

	if state := consumerState(tailscaleUnit, "external-integration"); state != "requested" {
		t.Fatalf("expected consumer demand requested after concurrent enable, got %q", state)
	}
	inspectDone := make(chan error, 1)
	go func() {
		inspectDone <- f.store.Inspect(func(files nettxn.Snapshot, pending bool) error {
			if pending {
				return errors.New("journal left pending")
			}
			if _, ok := files[nettxn.Managed]; !ok {
				return errors.New("managed plan missing after commit")
			}
			return nil
		})
	}()
	select {
	case err := <-inspectDone:
		if err != nil {
			t.Fatalf("post-concurrency journal check failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("store lock not released after concurrent operations")
	}
	f.assertLocksReleased()
}

func TestComponentGuardHoldsStoreLockWhenNoJournal(t *testing.T) {
	f := newTailscaleLockFixture(t)
	// Unconfigured host: no journal.json and no Managed Netplan definition.
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	tsDo = func(name string, args ...string) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return nil
	}

	actionDone := make(chan error, 1)
	go func() {
		actionDone <- enableComponent("tailscale", io.Discard)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("component action never reached system side effect")
	}

	probeDone := make(chan error, 1)
	go func() {
		probeDone <- f.store.WithLocked(func(*nettxn.LockedStore) error { return nil })
	}()
	probeFinished := false
	select {
	case <-probeDone:
		probeFinished = true
	case <-time.After(150 * time.Millisecond):
	}
	close(release)

	var actionErr error
	select {
	case actionErr = <-actionDone:
	case <-time.After(2 * time.Second):
		t.Fatal("component action did not finish after releasing system side effect")
	}
	var probeErr error
	if !probeFinished {
		select {
		case probeErr = <-probeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("store lock probe did not finish after component action")
		}
	}
	if probeFinished {
		t.Fatal("no-journal component guard held only componentLock; concurrent store lock acquisition was not excluded")
	}
	if actionErr != nil {
		t.Fatalf("enable tailscale on unconfigured host failed: %v", actionErr)
	}
	if probeErr != nil {
		t.Fatalf("store lock probe failed: %v", probeErr)
	}
	if _, err := os.Stat(filepath.Join(f.store.State, "journal.json")); !os.IsNotExist(err) {
		t.Fatalf("unconfigured host must remain without journal (err=%v)", err)
	}
	f.assertLocksReleased()
}

func TestTailscaleCommitSaveFailureDoesNotSyncCommittedMarker(t *testing.T) {
	f := newTailscaleLockFixture(t)
	f.setCommitted(tailscaleLifecyclePlanWithoutSection())
	markerPath := filepath.Join(f.store.State, "managed")
	if err := os.Remove(markerPath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	var mu sync.Mutex
	saveCalls := 0
	nettxn.JournalWriteHook = func(path string, file nettxn.File, write func(string, nettxn.File) error) error {
		mu.Lock()
		saveCalls++
		call := saveCalls
		mu.Unlock()
		if call == 2 {
			return errors.New("injected confirm save failure")
		}
		return write(path, file)
	}
	t.Cleanup(func() { nettxn.JournalWriteHook = nil })

	err := runWithLockTimeout(t, "enable with confirm save failure", func() error {
		return enableComponent("tailscale", io.Discard)
	})
	if err == nil || !strings.Contains(err.Error(), "injected confirm save failure") {
		t.Fatalf("expected injected confirm save failure, got %v", err)
	}
	if _, statErr := os.Stat(markerPath); statErr == nil {
		t.Fatal("managed marker synced as committed although journal save failed")
	} else if !os.IsNotExist(statErr) {
		t.Fatalf("unexpected marker stat error: %v", statErr)
	}
	if _, statErr := os.Stat(componentConsumersFile); !os.IsNotExist(statErr) {
		t.Fatalf("failed commit must not record consumer demand (err=%v)", statErr)
	}
	var pending bool
	if err := f.store.Inspect(func(nettxn.Snapshot, bool) error { return nil }); err != nil {
		t.Fatalf("persisted pending journal cannot be inspected: %v", err)
	}
	// Confirm the persisted journal still holds the pending transaction.
	if err := f.store.WithLocked(func(ls *nettxn.LockedStore) error {
		return ls.Inspect(func(files nettxn.Snapshot, p bool) error {
			pending = p
			if !p {
				return errors.New("expected persisted pending transaction")
			}
			if _, ok := files[nettxn.Managed]; !ok {
				return errors.New("missing pending managed snapshot")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("inspect persisted pending journal: %v", err)
	}
	if !pending {
		t.Fatal("persisted journal was not pending after failed confirm save")
	}
	f.assertLocksReleased()
}

func TestTailscaleCommitSaveCorruptJournalDoesNotWriteCommittedMarker(t *testing.T) {
	f := newTailscaleLockFixture(t)
	f.setCommitted(tailscaleLifecyclePlanWithoutSection())
	next := tailscaleLifecyclePlan(true, false)
	nextFile, err := encodeManagedPlanForTest(next)
	if err != nil {
		t.Fatal(err)
	}
	markerPath := managedMarkerPath()
	if err := os.Remove(markerPath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	corrupt, err := json.Marshal(map[string]any{
		"Original": nil,
		"Current":  nettxn.Snapshot{nettxn.Managed: nextFile},
		"Pending":  nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	saveCalls := 0
	nettxn.JournalWriteHook = func(path string, file nettxn.File, write func(string, nettxn.File) error) error {
		mu.Lock()
		saveCalls++
		call := saveCalls
		mu.Unlock()
		if call == 2 {
			if err := os.WriteFile(path, corrupt, 0600); err != nil {
				return err
			}
			return errors.New("injected confirm save failure")
		}
		return write(path, file)
	}
	t.Cleanup(func() { nettxn.JournalWriteHook = nil })

	var commitErr error
	if err := f.store.WithLocked(func(ls *nettxn.LockedStore) error {
		commitErr = commitPlanDirect(next, ls)
		return nil
	}); err != nil {
		t.Fatalf("WithLocked returned unexpected error: %v", err)
	}
	if commitErr == nil || !strings.Contains(commitErr.Error(), "invalid journal") {
		t.Fatalf("expected invalid journal error from commitPlanDirect, got %v", commitErr)
	}
	if _, statErr := os.Stat(markerPath); statErr == nil {
		t.Fatal("syncManagedMarkerAfterTxnLocked wrote managed marker despite corrupt journal reload")
	} else if !os.IsNotExist(statErr) {
		t.Fatalf("unexpected marker stat error: %v", statErr)
	}
}
