package gateway

import (
	"errors"
	"fmt"
	"io"
)

const readyUsage = "usage: router-kit ready core|lan"

// readyCommand provides mode-aware readiness checks for systemd and operators.
// It never requires WAN internet or optional proxy software to be healthy,
// preserving LinkOnly and offline PPPoE LAN management.
func readyCommand(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New(readyUsage)
	}
	target := args[1]
	if target != "core" && target != "lan" {
		return errors.New(readyUsage)
	}
	if !sysActive(guardService) {
		return errors.New("core not ready: linux-router-kit-guard.service is inactive")
	}
	p, owned, err := sysLive()
	if err != nil {
		return fmt.Errorf("core not ready: %w", err)
	}
	if target == "core" {
		fmt.Fprintf(out, "core ready (configured=%t)\n", owned)
		return nil
	}
	if !owned {
		return errors.New("lan not ready: router configuration not committed")
	}
	if err := sysCheckGuard(p); err != nil {
		return fmt.Errorf("lan not ready: guard check failed: %w", err)
	}
	if err := sysLanLink(p); err != nil {
		return fmt.Errorf("lan not ready: %w", err)
	}
	if len(p.Config.LAN.Interfaces) == 0 {
		return errors.New("lan not ready: no LAN interfaces configured")
	}
	fmt.Fprintf(out, "lan ready (iface=%s link_only=%t)\n", p.lan(), p.LinkOnly)
	return nil
}
