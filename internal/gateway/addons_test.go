package gateway

import (
	"strings"
	"testing"
)

func TestAddonConfig(t *testing.T) {
	raw := []byte(`{"inbounds":[{"listen":"0.0.0.0","port":10808},{"port":10809}],"outbounds":[{"tag":"preserved"}]}`)
	b, e := loopbackConfig(raw, 10808, 10809)
	if e != nil || strings.Count(string(b), "127.0.0.1") != 2 || !strings.Contains(string(b), "preserved") {
		t.Fatal("did not preserve outbound and restrict listeners")
	}
	for _, v := range []string{"{}", "invalid", string(raw), `{"inbounds":[{"port":5355},{"port":5355}]}`} {
		if _, e := loopbackConfig([]byte(v), 5355); e == nil {
			t.Fatal("accepted unexpected input")
		}
	}
}

func TestPrivateDNSPrecedesDirectAndFallback(t *testing.T) {
	q := Policy{DirectDomains: []string{"home.arpa"}, DirectDNS: "192.0.2.1", ProtectedDNS: "192.0.2.3"}
	s := q.config("br-lan", "10.77.0.1", "socks5://192.0.2.1:1080")
	local := strings.Index(s, "qname(suffix: home.arpa, suffix: local) -> localdns")
	if local < 0 || local > strings.Index(s, "qname(suffix:home.arpa) -> plain") || !strings.Contains(s, "localdns: 'tcp+udp://127.0.0.1:5354'") || !strings.Contains(s, "dip(127.0.0.1) -> direct") {
		t.Fatal("private DNS must stay on loopback")
	}
}
