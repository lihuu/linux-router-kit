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
)

const defaultComponentConsumersFile = "/etc/linux-router-kit/component-consumers.json"

var (
	componentConsumersFile = defaultComponentConsumersFile
	componentConsumersMu   sync.Mutex
)

// consumerRegistry persists explicit per-unit demand by caller (e.g.
// "components", "addons") so stopping one caller never kills a shared unit
// that another caller still requires. Missing file means legacy/unknown state.
type consumerRegistry map[string][]string

func loadComponentConsumers() (consumerRegistry, bool, error) {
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

func saveComponentConsumers(reg consumerRegistry) error {
	if err := os.MkdirAll(filepath.Dir(componentConsumersFile), 0700); err != nil {
		return err
	}
	for unit, list := range reg {
		if len(list) == 0 {
			delete(reg, unit)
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

func setComponentConsumer(unit, consumer string, want bool) ([]string, error) {
	componentConsumersMu.Lock()
	defer componentConsumersMu.Unlock()
	reg, _, err := loadComponentConsumers()
	if err != nil {
		return nil, err
	}
	list := reg[unit]
	idx := slices.Index(list, consumer)
	if want {
		if idx < 0 {
			list = append(list, consumer)
		}
	} else if idx >= 0 {
		list = slices.Delete(list, idx, idx+1)
	}
	if len(list) == 0 {
		delete(reg, unit)
	} else {
		sort.Strings(list)
		reg[unit] = slices.Compact(list)
	}
	if err := saveComponentConsumers(reg); err != nil {
		return nil, err
	}
	return append([]string(nil), reg[unit]...), nil
}

func otherComponentConsumers(unit, self string) ([]string, error) {
	componentConsumersMu.Lock()
	defer componentConsumersMu.Unlock()
	reg, _, err := loadComponentConsumers()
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

func formatConsumerBlockError(unit, self string, others []string) error {
	return fmt.Errorf("cannot stop %s requested by %s: still required by %s", unit, self, strings.Join(others, ", "))
}

// unitConsumers reports explicit persisted demand when the registry exists, and
// preserves "unknown" on legacy hosts without consumer tracking.
func unitConsumers(unit string, known []string, extra []ServiceConsumer) []ServiceConsumer {
	componentConsumersMu.Lock()
	reg, exists, err := loadComponentConsumers()
	componentConsumersMu.Unlock()
	if err != nil || !exists {
		out := make([]ServiceConsumer, 0, len(known)+len(extra))
		for _, name := range known {
			out = append(out, ServiceConsumer{name, "unknown"})
		}
		return append(out, extra...)
	}
	activeSet := map[string]bool{}
	for _, c := range reg[unit] {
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
