package gateway

import (
	"errors"
	"fmt"
	"linux-router-kit/internal/nettxn"
	"net/netip"
	"os"
	"strings"
)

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
	err := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
		f, ok := files[nettxn.Managed]
		if !ok {
			return nil
		}
		p, e := decode(f)
		if e != nil {
			lockdownReason = "managed configuration validation failed: " + e.Error()
			return e
		}
		wanHint = p.Config.WAN.Interface
		if p.LinkOnly {
			return nil
		}
		if e = checkGuard(p); e != nil {
			// Protection was lost or altered at runtime: drop forwarding first, then restore guard or fail closed.
			qErr := quiet()
			if gErr := guard(p); gErr != nil {
				lockdownReason = "runtime firewall check and restore failed: " + errors.Join(e, gErr).Error()
				return errors.Join(e, qErr, gErr)
			}
			if pfx, perr := netip.ParsePrefix(p.Config.LAN.AddressCIDR); perr == nil {
				keepTS := p.Config.LAN.TailscaleManagement || (p.Config.Tailscale != nil && p.Config.Tailscale.Enabled)
				if purged, cerr := purgeInboundWANConntrack(pfx.Masked(), keepTS); cerr == nil {
					recordFirewallRestore(purged)
					fmt.Fprintf(os.Stderr, "purged %d inbound WAN conntrack entries after firewall restore\n", purged)
				} else {
					recordFirewallRestore(0)
				}
			} else {
				recordFirewallRestore(0)
			}
			fmt.Fprintln(os.Stderr, "restored missing firewall guard after runtime check failure:", e)
			if qErr != nil {
				return qErr
			}
		}
		if e = link(p); e != nil {
			if p.Config.WAN.Mode == "pppoe" && lanLink(p) == nil && !strings.Contains(e.Error(), "overlaps LAN") {
				if err := suspendWAN(); err != nil {
					return errors.Join(e, err)
				}
				if !pending {
					if err := ensureLANDNS(p); err != nil {
						return errors.Join(e, err)
					}
				}
				fmt.Fprintln(os.Stderr, "PPPoE WAN unavailable; forwarding suspended while LAN DHCP stays active:", e)
				return nil
			}
			if err := quiet(); err != nil {
				return errors.Join(e, err)
			}
			fmt.Fprintln(os.Stderr, "forwarding and DHCP suspended:", e)
			return nil
		}
		if pending {
			return nil
		}
		if textFile("/proc/sys/net/ipv4/ip_forward") == "1" && active(dnsService) {
			if do("systemctl", "is-failed", "--quiet", "linux-router-kit-online.service") == nil {
				return do("systemctl", "--no-block", "start", "linux-router-kit-online.service")
			}
			return p.fallback()
		}
		if err := quiet(); err != nil {
			return err
		}
		if e := enable(p); e != nil {
			return e
		}
		if do("systemctl", "is-failed", "--quiet", "linux-router-kit-online.service") == nil {
			return do("systemctl", "--no-block", "start", "linux-router-kit-online.service")
		}
		return nil
	})
	if err != nil {
		if lockdownReason != "" {
			return failClosedLockdown(lockdownReason, wanHint)
		}
		// Inspect-level failure (corrupt journal, stopped manual recovery, or Netplan tampering) must also lock down.
		if hasManagedArtifacts() {
			return failClosedLockdown("journal integrity error: "+err.Error(), wanHint)
		}
	}
	return err
}
