package nettxn

import (
	"strings"
	"testing"
)

const cloud = `network:
  version: 2
  ethernets:
    eth0:
      match:
        macaddress: "02:00:00:00:00:01"
      dhcp4: true
      dhcp6: true
      set-name: eth0
`

func TestDetach(t *testing.T) {
	selected := map[string]string{"eth0": "02:00:00:00:00:01"}
	out, e := Detach([]byte(cloud), selected)
	must(t, e)
	if out != nil {
		t.Fatal(string(out))
	}
	other := "    eth2:\n      addresses: [192.0.2.3/24]\n"
	out, e = Detach([]byte(cloud+other), selected)
	must(t, e)
	if strings.Contains(string(out), "eth0") || !strings.Contains(string(out), "192.0.2.3/24") {
		t.Fatal(string(out))
	}
	for _, bad := range []string{cloud + "---\n{}", cloud + "  bridges: {}", cloud + "      optional: &x true", cloud + "      dhcp4: false", cloud + "      routes: []", strings.Replace(cloud, "00:01", "00:02", 1), cloud + "    eth2:\n      match: {name: '*'}"} {
		if _, e := Detach([]byte(bad), selected); e == nil {
			t.Fatal(bad)
		}
	}
}
