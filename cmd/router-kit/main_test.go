package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	const prefix = "../../examples/"
	for _, c := range []struct {
		args     []string
		code     int
		contains string
	}{
		{[]string{"discover", "-inventory", prefix + "inventory.synthetic.json"}, 0, `"interfaces"`},
		{[]string{"validate", "-config", prefix + "static-single.json", "-inventory", prefix + "inventory.synthetic.json"}, 0, `"status": "valid"`},
		{[]string{"validate", "-config", prefix + "static-single.json", "-inventory", prefix + "inventory-conflict.synthetic.json"}, 2, `"code": "port_conflict"`},
		{[]string{"preview", "-config", prefix + "dhcp-bridge.json", "-inventory", prefix + "inventory.synthetic.json"}, 3, `"propose_bridge_members"`},
		{[]string{"apply"}, 1, "Usage: router-kit discover"},
		{[]string{"help"}, 0, "init [--components ...]"},
		{[]string{"help"}, 0, "dhcp6c preflight|hook|status|merge-dns"},
		{[]string{"dhcp6c", "status"}, 1, "root required"},
		{[]string{"mitm", "sync-dae"}, 1, "root required"},
		{[]string{"init", "--dry-run"}, 1, "root required"},
	} {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := run(c.args, &out, &stderr); code != c.code || !strings.Contains(out.String()+stderr.String(), c.contains) {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
			}
		})
	}
}
