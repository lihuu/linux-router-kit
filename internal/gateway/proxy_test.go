package gateway

import (
	"linux-router-kit/internal/router"
	"strings"
	"testing"
)

func TestProtected(t *testing.T) {
	q := Policy{Direct: []string{"192.0.2.1"}, Forced: []string{"192.0.2.3"}, Ordinary: []string{"192.0.2.4"}, DirectDNS: "192.0.2.1", ProtectedDNS: "192.0.2.3", DirectDomains: []string{"lrk.test"}}
	p := Plan{Config: router.Config{WAN: router.WAN{Interface: "eth0"}, LAN: router.LAN{Interfaces: []string{"eth1"}, AddressCIDR: "10.77.0.1/24"}}, Proxy: &q}
	if e := q.validate(); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(q.allowed(), "192.0.2.4") || !strings.Contains(p.rules(), "ip daddr !=") || strings.Contains(p.dns(), "resolv-file=") {
		t.Fatal(p.rules())
	}
	q.AllowFallback = true
	if strings.Contains(q.allowed(), "192.0.2.3") || !strings.Contains(q.allowed(), "192.0.2.4") {
		t.Fatal(q.allowed())
	}
	q.DirectDomains = []string{"foo\nserver=1"}
	if q.validate() == nil {
		t.Fatal("malformed suffix")
	}
}

func TestVerifyProxyState(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		p := Plan{}
		if enabled {
			p.Proxy = &Policy{}
		}
		for _, running := range []bool{false, true} {
			if (p.verifyProxy(running) == nil) != (enabled == running) {
				t.Fatalf("enabled=%v running=%v", enabled, running)
			}
		}
	}
}
