//go:build linux

package netstate

import (
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func TestParseNFTSetCounters(t *testing.T) {
	ip1 := netip.MustParseAddr("192.168.2.101").AsSlice()
	ip2 := netip.MustParseAddr("192.168.2.102").AsSlice()
	elems := []nftables.SetElement{
		{Key: ip1, Counter: &expr.Counter{Packets: 120, Bytes: 48000}},
		{Key: ip2, Counter: &expr.Counter{Packets: 5, Bytes: 512}},
		{Key: []byte{1, 2}, Counter: &expr.Counter{Packets: 1, Bytes: 1}}, // invalid IPv4 key
		{Key: ip1, Counter: nil}, // missing counter
	}
	got := ParseNFTSetCounters(elems)
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(got), got)
	}
	if got["192.168.2.101"] != (CounterPair{Packets: 120, Bytes: 48000}) {
		t.Fatalf("unexpected counter for .101: %+v", got["192.168.2.101"])
	}
	if got["192.168.2.102"] != (CounterPair{Packets: 5, Bytes: 512}) {
		t.Fatalf("unexpected counter for .102: %+v", got["192.168.2.102"])
	}
}

func TestParseNFTSetCounters6(t *testing.T) {
	gua := netip.MustParseAddr("2001:0db8:0002::0010").AsSlice()
	ula := netip.MustParseAddr("fd12:3456:789a::42").AsSlice()
	v4 := netip.MustParseAddr("192.168.2.10").AsSlice()
	mapped := netip.MustParseAddr("::ffff:192.168.2.10").AsSlice()
	lo := netip.MustParseAddr("::1").AsSlice()
	mc := netip.MustParseAddr("ff02::1").AsSlice()
	unspec := netip.MustParseAddr("::").AsSlice()
	elems := []nftables.SetElement{
		{Key: gua, Counter: &expr.Counter{Packets: 30, Bytes: 9000}},
		{Key: ula, Counter: &expr.Counter{Packets: 4, Bytes: 600}},
		{Key: v4, Counter: &expr.Counter{Packets: 1, Bytes: 1}},
		{Key: mapped, Counter: &expr.Counter{Packets: 1, Bytes: 1}},
		{Key: lo, Counter: &expr.Counter{Packets: 1, Bytes: 1}},
		{Key: mc, Counter: &expr.Counter{Packets: 1, Bytes: 1}},
		{Key: unspec, Counter: &expr.Counter{Packets: 1, Bytes: 1}},
		{Key: gua, Counter: nil},
	}
	got := ParseNFTSetCounters6(elems)
	if len(got) != 2 {
		t.Fatalf("expected 2 IPv6 entries, got %d: %+v", len(got), got)
	}
	if got["2001:db8:2::10"] != (CounterPair{Packets: 30, Bytes: 9000}) {
		t.Fatalf("unexpected counter for GUA: %+v", got["2001:db8:2::10"])
	}
	if got["fd12:3456:789a::42"] != (CounterPair{Packets: 4, Bytes: 600}) {
		t.Fatalf("unexpected counter for ULA: %+v", got["fd12:3456:789a::42"])
	}
}

func TestParseNFTSetCountersJSONDualStack(t *testing.T) {
	v4Up := `{"nftables":[{"set":{"name":"client_up","elem":[{"elem":{"val":"192.168.2.5","counter":{"packets":7,"bytes":417}}},{"elem":{"val":"2001:db8:2::5","counter":{"packets":99,"bytes":9999}}}]}}]}`
	v4Down := `{"nftables":[{"set":{"name":"client_down","elem":[{"elem":{"val":"192.168.2.5","counter":{"packets":9,"bytes":8192}}}]}}]}`
	v6Up := `{"nftables":[{"set":{"name":"client_up6","elem":[{"elem":{"val":"2001:0db8:0002::0005","counter":{"packets":12,"bytes":1200}}},{"elem":{"val":"192.168.2.5","counter":{"packets":1,"bytes":1}}},{"elem":{"val":"::ffff:192.168.2.5","counter":{"packets":1,"bytes":1}}},{"elem":{"val":"ff02::1","counter":{"packets":1,"bytes":1}}}]}}]}`
	v6Down := `{"nftables":[{"set":{"name":"client_down6","elem":[{"elem":{"val":"2001:db8:2::5","counter":{"packets":25,"bytes":25000}}},{"elem":{"val":"fd00:1234::7","counter":{"packets":2,"bytes":300}}}]}}]}`

	gotUp4 := ParseNFTSetCountersJSON(v4Up, false)
	if len(gotUp4) != 1 || gotUp4["192.168.2.5"] != (CounterPair{Packets: 7, Bytes: 417}) {
		t.Fatalf("unexpected client_up JSON parse: %+v", gotUp4)
	}
	gotDown4 := ParseNFTSetCountersJSON(v4Down, false)
	if len(gotDown4) != 1 || gotDown4["192.168.2.5"] != (CounterPair{Packets: 9, Bytes: 8192}) {
		t.Fatalf("unexpected client_down JSON parse: %+v", gotDown4)
	}
	gotUp6 := ParseNFTSetCountersJSON(v6Up, true)
	if len(gotUp6) != 1 || gotUp6["2001:db8:2::5"] != (CounterPair{Packets: 12, Bytes: 1200}) {
		t.Fatalf("unexpected client_up6 JSON parse: %+v", gotUp6)
	}
	gotDown6 := ParseNFTSetCountersJSON(v6Down, true)
	if len(gotDown6) != 2 ||
		gotDown6["2001:db8:2::5"] != (CounterPair{Packets: 25, Bytes: 25000}) ||
		gotDown6["fd00:1234::7"] != (CounterPair{Packets: 2, Bytes: 300}) {
		t.Fatalf("unexpected client_down6 JSON parse: %+v", gotDown6)
	}
	if empty := ParseNFTSetCountersJSON("", true); len(empty) != 0 {
		t.Fatalf("expected empty map for missing/empty set JSON, got %+v", empty)
	}
	if bad := ParseNFTSetCountersJSON("{not-json", true); len(bad) != 0 {
		t.Fatalf("expected empty map for malformed JSON, got %+v", bad)
	}
}

func TestParsePreroutingRuleCounters(t *testing.T) {
	rules := []*nftables.Rule{
		// tcp dport 8443 counter dnat
		{
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("eth0\x00")},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
				&expr.Payload{Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2, DestRegister: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x20, 0xfb}}, // 8443
				&expr.Counter{Packets: 42, Bytes: 9876},
			},
		},
		// udp dport 51820 counter dnat (using IPv4 header payload for proto)
		{
			Exprs: []expr.Any{
				&expr.Payload{Base: expr.PayloadBaseNetworkHeader, Offset: 9, Len: 1, DestRegister: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{17}},
				&expr.Payload{Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2, DestRegister: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0xca, 0x6c}}, // 51820
				&expr.Counter{Packets: 7, Bytes: 1200},
			},
		},
		// rule without counter -> ignored
		{
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
				&expr.Payload{Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2, DestRegister: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x00, 0x50}},
			},
		},
		nil,
	}

	got := ParsePreroutingRuleCounters(rules)
	if len(got) != 2 {
		t.Fatalf("expected 2 prerouting counters, got %d: %+v", len(got), got)
	}
	if got["tcp:8443"] != [2]uint64{42, 9876} {
		t.Fatalf("unexpected tcp:8443 counter: %+v", got["tcp:8443"])
	}
	if got["udp:51820"] != [2]uint64{7, 1200} {
		t.Fatalf("unexpected udp:51820 counter: %+v", got["udp:51820"])
	}
}
