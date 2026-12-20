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
