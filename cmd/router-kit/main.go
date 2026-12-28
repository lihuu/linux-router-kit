package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"linux-router-kit/internal/gateway"
	"linux-router-kit/internal/router"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errOut io.Writer) int {
	usage := func(w io.Writer) {
		fmt.Fprintln(w, "Usage: router-kit discover [-inventory FILE] | validate -config FILE [-inventory FILE] | preview -config FILE [-inventory FILE] [-baseline FILE] | version\nRoot: init [--components ...] | services [status|list|audit] [--json]|logs <unit> | components status|install|enable|disable|remove | timers [status|list] [--json]|run|enable|disable|logs | mitm sync-dae|unsync-dae | addons status|enable|disable | netstate [--json] | daemon | dhcp6c preflight|hook|status|merge-dns | pppoe status|set-secret|redial|preflight | ssh audit|harden | tailscale status|install|enable|disable|sync | install | bootstrap [--yes] [--dry-run] | plan CONFIG links|router|proxy | configure CONFIG links|router|proxy DIGEST --confirm-migration-isolation-console | confirm TOKEN --verified-new-management | status | uninstall --restore-original")
	}
	fail := func(err error) int { fmt.Fprintln(errOut, err); return 1 }
	if len(args) == 0 {
		usage(errOut)
		return 1
	}
	command := args[0]
	switch command {
	case "ready", "services", "addons", "components", "timers", "dhcp6c", "mitm", "migrate", "rebuild", "rulesets", "daemon", "netstate", "pppoe", "ssh", "ssh-audit", "tailscale", "install", "init", "bootstrap", "status", "plan", "configure", "confirm", "web-init", "web-password", "web", "recover", "retry-restore", "guard", "removable", "lease-check", "online", "uninstall":
		if e := gateway.Run(args, out); e != nil {
			return fail(e)
		}
		return 0
	}
	if command == "version" || command == "-v" || command == "--version" {
		fmt.Fprintln(out, gateway.VersionString())
		return 0
	}
	if command == "-h" || command == "--help" || command == "help" {
		usage(out)
		return 0
	}
	if command != "discover" && command != "validate" && command != "preview" {
		usage(errOut)
		return 1
	}
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(errOut)
	input := f.String("inventory", "", "read inventory JSON instead of live discovery")
	var config, baseline *string
	if command != "discover" {
		config = f.String("config", "", "configuration JSON (required)")
	}
	if command == "preview" {
		baseline = f.String("baseline", "", "earlier inventory JSON, for identity and configuration comparison")
	}
	if err := f.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if f.NArg() != 0 {
		return fail(fmt.Errorf("unexpected positional arguments"))
	}
	if config != nil && *config == "" {
		return fail(fmt.Errorf("-config is required"))
	}
	var inv router.Inventory
	var err error
	if *input != "" {
		inv, err = load[router.Inventory](*input)
	} else {
		inv, err = router.Discover(context.Background())
	}
	if err != nil {
		return fail(err)
	}
	emit := func(v any) int {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		if err := e.Encode(v); err != nil {
			return fail(err)
		}
		return 0
	}
	if command == "discover" {
		return emit(inv)
	}
	c, err := load[router.Config](*config)
	if err != nil {
		return fail(err)
	}
	var value any
	var report router.Report
	if command == "validate" {
		report = router.Validate(c, inv)
		value = report
	} else {
		var prior *router.Inventory
		if *baseline != "" {
			b, err := load[router.Inventory](*baseline)
			if err != nil {
				return fail(err)
			}
			prior = &b
		}
		p := router.Plan(c, inv, prior)
		report = p.Report
		value = p
	}
	if code := emit(value); code != 0 {
		return code
	}
	switch report.Status {
	case "invalid":
		return 2
	case "needs_verification":
		return 3
	default:
		return 0
	}
}

func load[T any](name string) (T, error) {
	var zero T
	f, err := os.Open(name)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	// No devices, pipes or sockets as configuration inputs.
	st, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if !st.Mode().IsRegular() {
		return zero, fmt.Errorf("%s is not a regular file", name)
	}
	v, err := router.Decode[T](f)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}
