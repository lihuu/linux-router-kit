package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"linux-router-kit/internal/nettxn"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
)

const (
	defaultComponentConsumersFile = "/etc/linux-router-kit/component-consumers.json"
	defaultComponentOwnershipFile = "/var/lib/linux-router-kit/component-ownership.json"
)

var (
	componentConsumersFile = defaultComponentConsumersFile
	componentOwnershipFile = defaultComponentOwnershipFile
	componentConsumersMu   sync.Mutex
)

// componentOwnershipEntry records whether a component was installed by
// router-kit itself or detected as preexisting/externally managed.
type componentOwnershipEntry struct {
	Ownership   string   `json:"ownership"` // "router-kit" | "external"
	InstalledAt string   `json:"installed_at,omitempty"`
	Source      string   `json:"source,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Package     string   `json:"package,omitempty"`
}

type componentOwnershipManifest map[string]componentOwnershipEntry

// consumerRegistry persists explicit per-unit demand by caller (e.g.
// "components", "addons"). A missing unit key means legacy/unknown state (never
// infer "no consumers" just because another unit was written to this file).
// An explicit empty slice [] means tracked with zero active consumers.
type consumerRegistry map[string][]string

func componentLockPath() string {
	return componentConsumersFile + ".lock"
}

// withComponentLock serializes component demand and lifecycle mutations across
// both goroutines and separate OS processes (CLI / Web / daemon).
// Global lock order: store lock (if needed) MUST be acquired before componentLock.
func withComponentLock(fn func() error) error {
	componentConsumersMu.Lock()
	defer componentConsumersMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(componentConsumersFile), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(componentLockPath(), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// withComponentGuard enforces the global lock order (store lock -> componentLock)
// and rejects mutations whenever a network transaction is pending or corrupted.
func withComponentGuard(fn func() error) error {
	return withComponentGuardTxn(func(_ *nettxn.LockedStore, _ nettxn.Snapshot) error {
		return fn()
	})
}

// withComponentGuardTxn is withComponentGuard plus a lock-bound store view and
// verified snapshot. Callbacks that update the journal must use the supplied
// LockedStore instead of reacquiring the exclusive store lock.
func withComponentGuardTxn(fn func(*nettxn.LockedStore, nettxn.Snapshot) error) error {
	// Always take the store lock first, including unmanaged hosts without a
	// journal. That keeps one lock order (store -> component) and makes a
	// concurrent first takeover serialize instead of racing this guard.
	return store.WithLocked(func(ls *nettxn.LockedStore) error {
		return ls.InspectGuard(func(files nettxn.Snapshot, initialized, pending bool) error {
			if pending {
				return errors.New("pending network transaction")
			}
			if !initialized {
				if _, ok := files[nettxn.Managed]; ok {
					return errors.New("unowned project file")
				}
			}
			return withComponentLock(func() error {
				return fn(ls, files)
			})
		})
	})
}

func loadComponentConsumersLocked() (consumerRegistry, bool, error) {
	raw, err := os.ReadFile(componentConsumersFile)
	if os.IsNotExist(err) {
		return consumerRegistry{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var reg consumerRegistry
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, false, fmt.Errorf("parse %s: %w", componentConsumersFile, err)
	}
	if reg == nil {
		reg = consumerRegistry{}
	}
	return reg, true, nil
}

func saveComponentConsumersLocked(reg consumerRegistry) error {
	if err := os.MkdirAll(filepath.Dir(componentConsumersFile), 0700); err != nil {
		return err
	}
	for unit, list := range reg {
		if len(list) == 0 {
			// Keep an explicit empty slice so tracked units are not conflated with untracked legacy units.
			reg[unit] = []string{}
			continue
		}
		sort.Strings(list)
		reg[unit] = slices.Compact(list)
	}
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return err
	}
	return private(componentConsumersFile, append(data, '\n'))
}

func loadComponentOwnershipLocked() (componentOwnershipManifest, bool, error) {
	raw, err := os.ReadFile(componentOwnershipFile)
	if os.IsNotExist(err) {
		return componentOwnershipManifest{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var manifest componentOwnershipManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, false, fmt.Errorf("parse %s: %w", componentOwnershipFile, err)
	}
	if manifest == nil {
		return nil, false, fmt.Errorf("parse %s: expected JSON object", componentOwnershipFile)
	}
	return manifest, true, nil
}

func saveComponentOwnershipLocked(manifest componentOwnershipManifest) error {
	if err := os.MkdirAll(filepath.Dir(componentOwnershipFile), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return private(componentOwnershipFile, append(data, '\n'))
}

func recordComponentOwnershipLocked(canon string, entry componentOwnershipEntry) error {
	manifest, _, err := loadComponentOwnershipLocked()
	if err != nil {
		return err
	}
	manifest[canon] = entry
	return saveComponentOwnershipLocked(manifest)
}

func clearComponentOwnershipLocked(canon string) error {
	manifest, _, err := loadComponentOwnershipLocked()
	if err != nil {
		return err
	}
	delete(manifest, canon)
	return saveComponentOwnershipLocked(manifest)
}

func recordComponentOwnership(canon string, entry componentOwnershipEntry) error {
	return withComponentLock(func() error {
		return recordComponentOwnershipLocked(canon, entry)
	})
}

// recordExternalOwnershipIfAbsent records "external" ownership when reusing a
// preexisting binary/package without overwriting an existing ownership entry.
func recordExternalOwnershipIfAbsent(canon string, entry componentOwnershipEntry) error {
	return withComponentLock(func() error {
		manifest, _, err := loadComponentOwnershipLocked()
		if err != nil {
			return err
		}
		if _, exists := manifest[canon]; exists {
			return nil
		}
		entry.Ownership = "external"
		manifest[canon] = entry
		return saveComponentOwnershipLocked(manifest)
	})
}

type consumerSnapshot struct {
	tracked bool
	present bool
}

func setComponentConsumerLocked(unit, consumer string, want bool) (consumerSnapshot, []string, error) {
	reg, _, err := loadComponentConsumersLocked()
	if err != nil {
		return consumerSnapshot{}, nil, err
	}
	list, tracked := reg[unit]
	idx := slices.Index(list, consumer)
	snap := consumerSnapshot{tracked: tracked, present: idx >= 0}
	if want {
		if idx < 0 {
			list = append(list, consumer)
		}
	} else if idx >= 0 {
		list = slices.Delete(list, idx, idx+1)
	}
	if len(list) == 0 {
		reg[unit] = []string{}
	} else {
		sort.Strings(list)
		reg[unit] = slices.Compact(list)
	}
	if err := saveComponentConsumersLocked(reg); err != nil {
		return snap, nil, err
	}
	return snap, append([]string(nil), reg[unit]...), nil
}

func restoreComponentConsumerLocked(unit, consumer string, snap consumerSnapshot) error {
	reg, _, err := loadComponentConsumersLocked()
	if err != nil {
		return err
	}
	if !snap.tracked {
		delete(reg, unit)
		return saveComponentConsumersLocked(reg)
	}
	list := reg[unit]
	idx := slices.Index(list, consumer)
	if snap.present && idx < 0 {
		list = append(list, consumer)
	} else if !snap.present && idx >= 0 {
		list = slices.Delete(list, idx, idx+1)
	}
	if len(list) == 0 {
		reg[unit] = []string{}
	} else {
		sort.Strings(list)
		reg[unit] = slices.Compact(list)
	}
	return saveComponentConsumersLocked(reg)
}

func otherComponentConsumersLocked(unit, self string) ([]string, error) {
	reg, _, err := loadComponentConsumersLocked()
	if err != nil {
		return nil, err
	}
	var others []string
	for _, c := range reg[unit] {
		if c != self {
			others = append(others, c)
		}
	}
	return others, nil
}

func setComponentConsumer(unit, consumer string, want bool) ([]string, error) {
	var out []string
	err := withComponentLock(func() error {
		var e error
		_, out, e = setComponentConsumerLocked(unit, consumer, want)
		return e
	})
	return out, err
}

func otherComponentConsumers(unit, self string) ([]string, error) {
	var out []string
	err := withComponentLock(func() error {
		var e error
		out, e = otherComponentConsumersLocked(unit, self)
		return e
	})
	return out, err
}

func formatConsumerBlockError(unit, self string, others []string) error {
	return fmt.Errorf("cannot stop %s requested by %s: still required by %s", unit, self, strings.Join(others, ", "))
}

// unitConsumers reports explicit persisted demand when this specific unit has
// been recorded, and preserves "unknown" for untracked legacy units even when
// other units already exist in the registry file.
func unitConsumers(unit string, known []string, extra []ServiceConsumer) []ServiceConsumer {
	componentConsumersMu.Lock()
	reg, exists, err := loadComponentConsumersLocked()
	componentConsumersMu.Unlock()
	list, tracked := reg[unit]
	if err != nil || !exists || !tracked {
		out := make([]ServiceConsumer, 0, len(known)+len(extra))
		for _, name := range known {
			out = append(out, ServiceConsumer{name, "unknown"})
		}
		return append(out, extra...)
	}
	activeSet := map[string]bool{}
	for _, c := range list {
		activeSet[c] = true
	}
	out := make([]ServiceConsumer, 0, len(known)+len(extra))
	for _, name := range known {
		state := "none"
		if activeSet[name] {
			state = "requested"
		}
		out = append(out, ServiceConsumer{name, state})
	}
	return append(out, extra...)
}

func xrayConsumers() []ServiceConsumer {
	return unitConsumers(xrayService, []string{"components", "addons"}, []ServiceConsumer{{"node-dns", "dependency"}})
}

func mitmConsumers() []ServiceConsumer {
	return unitConsumers(mitmService, []string{"components"}, nil)
}

func tailscaleConsumers(configured bool) []ServiceConsumer {
	var extra []ServiceConsumer
	if configured {
		extra = append(extra, ServiceConsumer{"tailscale-firewall", "configured"})
	}
	return unitConsumers(tailscaleUnit, []string{"external-integration"}, extra)
}

// rejectIfPendingTxn prevents component mutations from racing with an
// unconfirmed network transaction. Unconfigured hosts without journal.json are allowed.
func rejectIfPendingTxn() error {
	if _, err := os.Stat(journalPath()); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	return store.Inspect(func(_ nettxn.Snapshot, pending bool) error {
		if pending {
			return errors.New("pending network transaction")
		}
		return nil
	})
}
