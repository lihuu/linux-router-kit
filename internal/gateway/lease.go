package gateway

import (
	"errors"
	"fmt"
	"linux-router-kit/internal/nettxn"
	"net/netip"
	"os"
	"strings"
	"time"
)

func reconcileLANIPv6Prefixes(p Plan) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	add := func(raw string) {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
			return
		}
		pfx = pfx.Masked()
		if !seen[pfx] {
			seen[pfx] = true
			out = append(out, pfx)
		}
	}
	if p.Config.IPv6 != nil {
		if p.Config.IPv6.LAN.StaticPrefix != "" {
			add(p.Config.IPv6.LAN.StaticPrefix)
		}
		if p.Config.IPv6.LAN.ULAEnabled && p.Config.IPv6.LAN.ULAPrefix != "" {
			add(p.Config.IPv6.LAN.ULAPrefix)
		}
	}
	if len(p.Config.LAN.Interfaces) > 0 {
		for _, raw := range dhcp6cIfaceIPv6Prefix(p.lan()) {
			add(raw)
		}
	}
	return out
}

const customDAERestrictedMarker = "lrk: custom_dae restricted"

var (
	sysNFTListTable = func() (string, error) { return run("", "nft", "list", "table", "inet", "lrk") }
	sysReadDNSFile  = func() ([]byte, error) { return os.ReadFile(dnsPath) }
	sysTestDNSConf  = func(conf string) error { _, err := run(conf, "dnsmasq", "--test", "--conf-file=-"); return err }
	sysHomeDNSOK    = func() bool {
		if !homeDNSLinkPresent() || !sysActive(homeDNSService) {
			return false
		}
		return healthDialTimeout("tcp4", "127.0.0.1:5354", 300*time.Millisecond) == nil
	}
)

// reconcileHomeDNS switches dnsmasq between loopback home-dns and safe
// local=/home.arpa/local/ only when the rendered config actually changes.
// Unchanged state never restarts dnsmasq.
func reconcileHomeDNS(p Plan) error {
	prev, err := sysReadDNSFile()
	if err != nil {
		return err
	}
	next := renderAddonDNS(p.dns(), sysHomeDNSOK())
	if next == string(prev) {
		return nil
	}
	if err := sysTestDNSConf(next); err != nil {
		return err
	}
	if err := sysWritePrivate(dnsPath, []byte(next)); err != nil {
		return err
	}
	if err := sysDo("systemctl", "restart", dnsService); err != nil {
		restoreErr := sysWritePrivate(dnsPath, prev)
		restartErr := sysDo("systemctl", "restart", dnsService)
		return errors.Join(err, restoreErr, restartErr)
	}
	return nil
}

// reconcileCustomDAEGuard enforces the fail-closed LAN->WAN drop rule while an
// opaque CustomDAE unit is inactive, and restores healthy forwarding when it recovers.
func reconcileCustomDAEGuard(p Plan) error {
	if p.CustomDAE == "" {
		return nil
	}
	out, err := sysNFTListTable()
	if err != nil {
		return err
	}
	restricted := strings.Contains(out, customDAERestrictedMarker)
	daeUp := sysActive(daeService)
	if !daeUp && !restricted {
		return sysApplyRestrictedGuard(p)
	}
	if daeUp && restricted {
		return sysGuard(p)
	}
	return nil
}

// Serializes lease events with configure, rollback and boot. A pending
// transaction may be suspended but cannot be activated by a renewal.
func reconcile() error {
	wanHint := readManagedWANHint()
	if _, e := os.Stat(journalPath()); os.IsNotExist(e) {
		if !hasManagedArtifacts() {
			return nil
		}
		return failClosedLockdown("managed configuration present without journal.json", wanHint)
	} else if e != nil {
		return failClosedLockdown("unable to stat journal.json: "+e.Error(), wanHint)
	}
	var lockdownReason string
	var callbackEntered bool
	err := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		callbackEntered = true
		f, ok := files[nettxn.Managed]
		if !ok {
			return nil
		}
		p, e := sysDecode(f)
		if e != nil {
			lockdownReason = "managed configuration validation failed: " + e.Error()
			return e
		}
		wanHint = p.Config.WAN.Interface
		if p.LinkOnly {
			return nil
		}
		if e = sysCheckGuard(p); e != nil {
			// Protection was lost or altered at runtime: drop forwarding first, then restore guard or fail closed.
			qErr := sysQuiet()
			if gErr := sysGuard(p); gErr != nil {
				lockdownReason = "runtime firewall check and restore failed: " + errors.Join(e, gErr).Error()
				return errors.Join(e, qErr, gErr)
			}
			var purgedV4, purgedV6 uint
			if pfx, perr := netip.ParsePrefix(p.Config.LAN.AddressCIDR); perr == nil {
				keepTS := p.Config.LAN.TailscaleManagement || (p.Config.Tailscale != nil && p.Config.Tailscale.Enabled)
				if n, cerr := purgeInboundWANConntrack(pfx.Masked(), keepTS); cerr == nil {
					purgedV4 = n
				}
			}
			if p.Config.LANIPv6Active() {
				if n, cerr := purgeInboundWANConntrackV6(reconcileLANIPv6Prefixes(p)); cerr == nil {
					purgedV6 = n
				}
			}
			totalPurged := purgedV4 + purgedV6
			recordFirewallRestore(totalPurged)
			if totalPurged > 0 {
				fmt.Fprintf(os.Stderr, "purged %d inbound WAN conntrack entries (v4=%d v6=%d) after firewall restore\n", totalPurged, purgedV4, purgedV6)
			}
			fmt.Fprintln(os.Stderr, "restored missing firewall guard after runtime check failure:", e)
			if qErr != nil {
				return qErr
			}
		}
		if e = sysLink(p); e != nil {
			if p.Config.WAN.Mode == "pppoe" && sysLanLink(p) == nil && !strings.Contains(e.Error(), "overlaps LAN") {
				if err := sysSuspendWAN(); err != nil {
					return errors.Join(e, err)
				}
				if !pending {
					if err := sysEnsureLANDNS(p); err != nil {
						return errors.Join(e, err)
					}
				}
				fmt.Fprintln(os.Stderr, "PPPoE WAN unavailable; forwarding suspended while LAN DHCP stays active:", e)
				return nil
			}
			if err := sysQuiet(); err != nil {
				return errors.Join(e, err)
			}
			fmt.Fprintln(os.Stderr, "forwarding and DHCP suspended:", e)
			return nil
		}
		if pending {
			return nil
		}
		if sysTextFile(ipv4ForwardPath) == "1" && sysActive(dnsService) {
			// Isolate IPv6 faults from the IPv4 core: repair IPv6 forwarding or dhcp6c
			// directly without calling sysQuiet() or disrupting dnsmasq/DAE/IPv4 forwarding.
			wantV6Fwd := "0"
			if p.Config.LANIPv6Active() {
				wantV6Fwd = "1"
			}
			fwd6 := sysTextFile(ipv6ForwardPath)
			v6FwdOK := fwd6 == wantV6Fwd || (wantV6Fwd == "0" && fwd6 == "")
			if !v6FwdOK {
				if err := sysDo("sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding="+wantV6Fwd); err != nil {
					fmt.Fprintln(os.Stderr, "warning: failed to reconcile IPv6 forwarding (IPv4 unaffected):", err)
				}
			}
			dhcp6cRunning := sysActive(dhcp6cService)
			if dhcp6cNeeded(p) && !dhcp6cRunning {
				if err := sysStartDHCP6C(p); err != nil {
					fmt.Fprintln(os.Stderr, "warning: failed to restart IPv6 dhcp6c (IPv4 unaffected):", err)
				}
			} else if !dhcp6cNeeded(p) && dhcp6cRunning {
				if err := sysStopDHCP6C(); err != nil {
					fmt.Fprintln(os.Stderr, "warning: failed to stop unexpected IPv6 dhcp6c (IPv4 unaffected):", err)
				}
			}
			if err := reconcileHomeDNS(p); err != nil {
				fmt.Fprintln(os.Stderr, "warning: failed to reconcile home-dns (IPv4 core unaffected):", err)
			}
			if err := reconcileCustomDAEGuard(p); err != nil {
				fmt.Fprintln(os.Stderr, "warning: failed to reconcile CustomDAE guard:", err)
			}
			if sysDo("systemctl", "is-failed", "--quiet", "linux-router-kit-online.service") == nil {
				return sysDo("systemctl", "--no-block", "start", "linux-router-kit-online.service")
			}
			if err := p.fallback(); err != nil {
				fmt.Fprintln(os.Stderr, "warning: optional proxy fallback failed (core routing unaffected):", err)
			}
			return nil
		}
		if err := sysQuiet(); err != nil {
			return err
		}
		if e := sysEnable(p); e != nil {
			return e
		}
		if sysDo("systemctl", "is-failed", "--quiet", "linux-router-kit-online.service") == nil {
			return sysDo("systemctl", "--no-block", "start", "linux-router-kit-online.service")
		}
		return nil
	})
	if err != nil {
		if lockdownReason != "" {
			return failClosedLockdown(lockdownReason, wanHint)
		}
		// Only Inspect-level failures (before callback runs: corrupt journal, stopped manual recovery,
		// or Netplan tampering) indicate compromised journal integrity. Runtime/transient errors inside
		// the callback (e.g. "no upstream DNS" or a child systemctl SIGHUP during needrestart) must NOT
		// lock down and bring WAN down — leave the firewall intact and let the next event/timer recover.
		if !callbackEntered && hasManagedArtifacts() {
			return failClosedLockdown("journal integrity error: "+err.Error(), wanHint)
		}
	}
	return err
}
