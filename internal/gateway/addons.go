package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linux-router-kit/internal/nettxn"
	"os"
	"time"
)

const addonDir = "/etc/linux-router-kit/addons/"

var addons = []string{xrayService, nodeDNSService, homeDNSService}

func loopbackConfig(raw []byte, ports ...int) ([]byte, error) {
	var doc map[string]json.RawMessage
	var inbound []map[string]json.RawMessage
	bad := errors.New("unexpected Xray inbound configuration")
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["inbounds"], &inbound) != nil || len(inbound) != len(ports) {
		return nil, bad
	}
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	for _, v := range inbound {
		var p int
		if json.Unmarshal(v["port"], &p) != nil || !want[p] {
			return nil, bad
		}
		delete(want, p)
		v["listen"] = json.RawMessage(`"127.0.0.1"`)
	}
	b, err := json.Marshal(inbound)
	if err != nil {
		return nil, bad
	}
	doc["inbounds"] = b
	return json.Marshal(doc)
}

const homeDNSWantLink = "/etc/systemd/system/multi-user.target.wants/linux-router-kit-home-dns.service"

var homeDNSLinkStat = os.Lstat

func homeDNSLinkPresent() bool {
	_, err := homeDNSLinkStat(homeDNSWantLink)
	return err == nil
}

// renderAddonDNS routes .home.arpa/.local to loopback home-dns only when the
// component is ready. Otherwise it keeps those names local to prevent leaking
// private hostnames to public upstream DNS.
func renderAddonDNS(conf string, homeDNSReady bool) string {
	if homeDNSReady {
		return conf + "server=/home.arpa/local/127.0.0.1#5354\n"
	}
	return conf + "local=/home.arpa/local/\n"
}

func addonDNS(conf string) string {
	return renderAddonDNS(conf, homeDNSLinkPresent() && sysActive(homeDNSService))
}

func addonCommand(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("addons status|enable|disable")
	}
	if args[1] == "status" {
		probe := newServiceProbe(runWithOutput)
		probe.load(addons...)
		for _, u := range addons {
			// This legacy command uses the exit status of is-enabled, which
			// also succeeds for some unit states that lack enablement links.
			fmt.Fprintf(out, "%s enabled=%t active=%t\n", u, do("systemctl", "is-enabled", "--quiet", u) == nil, probe.unit(u).active())
		}
		return nil
	}
	on := args[1] == "enable"
	if !on && args[1] != "disable" {
		return errors.New("addons status|enable|disable")
	}
	return setAddonsEnabled(on)
}

func setAddonsEnabled(on bool) error {
	ran := false
	err := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		ran = true
		if pending {
			return errors.New("pending network transaction")
		}
		p, err := decode(files[nettxn.Managed])
		if err != nil {
			return err
		}
		if p.LinkOnly || !active(dnsService) {
			return errors.New("requires active router DNS")
		}
		if on {
			for _, cfg := range []struct {
				src, dst string
				ports    []int
			}{
				{"etc/xray/config.json", "xray.json", []int{10808, 10809}},
				{"etc/xray-node-dns/config.json", "node-dns.json", []int{5355}},
			} {
				raw, e := os.ReadFile(addonDir + cfg.src)
				if e != nil {
					return e
				}
				safe, e := loopbackConfig(raw, cfg.ports...)
				if e != nil {
					return e
				}
				if e = private(addonDir+cfg.dst, safe); e != nil {
					return e
				}
			}
			if _, e := os.Stat(addonDir + "etc/dnsmasq.d/home-arpa.conf"); e != nil {
				return e
			}
		}
		previous, e := os.ReadFile(dnsPath)
		if e != nil {
			return e
		}
		var undo []func() error
		rollback := func(cause error) error {
			for i := len(undo) - 1; i >= 0; i-- {
				cause = errors.Join(cause, undo[i]())
			}
			return cause
		}
		return withComponentLock(func() error {
			for _, u := range addons {
				if u == xrayService {
					others, cerr := otherComponentConsumersLocked(u, "addons")
					if cerr != nil {
						return rollback(cerr)
					}
					snap, _, cerr := setComponentConsumerLocked(u, "addons", on)
					if cerr != nil {
						return rollback(cerr)
					}
					undo = append(undo, func() error {
						return restoreComponentConsumerLocked(xrayService, "addons", snap)
					})
					if !on && len(others) > 0 {
						continue
					}
				}
				enabled := do("systemctl", "is-enabled", "--quiet", u) == nil
				running := active(u)
				if enabled != on {
					op, rev := "enable", "disable"
					if !on {
						op, rev = rev, op
					}
					undo = append(undo, func() error { return do("systemctl", rev, u) })
					if e = do("systemctl", op, u); e != nil {
						return rollback(e)
					}
				}
				if running != on {
					op, rev := "start", "stop"
					if !on {
						op, rev = rev, op
					}
					undo = append(undo, func() error { return do("systemctl", rev, u) })
					if e = do("systemctl", op, u); e != nil {
						return rollback(e)
					}
				}
			}
			if on {
				time.Sleep(time.Second)
				for _, u := range addons {
					if !active(u) {
						return rollback(fmt.Errorf("%s startup failed", u))
					}
				}
			}
			next := addonDNS(p.dns())
			if next != string(previous) {
				if _, e = run(next, "dnsmasq", "--test", "--conf-file=-"); e != nil {
					return rollback(e)
				}
				if e = private(dnsPath, []byte(next)); e != nil {
					return rollback(e)
				}
				if e = do("systemctl", "restart", dnsService); e != nil {
					restore := private(dnsPath, previous)
					return rollback(errors.Join(e, restore, do("systemctl", "restart", dnsService)))
				}
			}
			return nil
		})
	})
	if err == nil && !ran {
		return errors.New("requires a committed router configuration")
	}
	return err
}
