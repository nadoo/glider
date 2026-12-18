package rule

import (
	"net/netip"
	"testing"
)

func TestProxyCIDRLongestPrefixMatchAcrossRules(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		rules := []*Config{
			{RulePath: "a.rule", CIDR: []string{"172.19.0.0/18", "2001:db8:1::/48"}},
			{RulePath: "b.rule", CIDR: []string{"172.16.0.0/12", "2001:db8::/32"}},
		}
		if reverse {
			rules[0], rules[1] = rules[1], rules[0]
		}

		p := NewProxy(nil, &Strategy{Strategy: "rr"}, rules)

		tests := []struct {
			addr string
			want string
		}{
			{addr: "172.19.0.1:443", want: "a"},
			{addr: "172.19.63.255:443", want: "a"},
			{addr: "172.16.0.1:443", want: "b"},
			{addr: "172.20.0.1:443", want: "b"},
			{addr: "[::ffff:172.19.0.1]:443", want: "a"},
			{addr: "[2001:db8:1::1]:443", want: "a"},
			{addr: "[2001:db8:2::1]:443", want: "b"},
			{addr: "1.1.1.1:443", want: "main"},
		}
		for _, test := range tests {
			if got := p.findDialer(test.addr).name; got != test.want {
				t.Fatalf("reverse=%v findDialer(%q) = %q, want %q", reverse, test.addr, got, test.want)
			}
		}
	}
}

func TestProxyDuplicateAndIPPriority(t *testing.T) {
	rules := []*Config{
		{
			RulePath: "first.rule",
			IP:       []string{"172.19.0.10"},
			CIDR:     []string{"10.0.0.5/24"},
		},
		{
			RulePath: "second.rule",
			CIDR:     []string{"10.0.0.0/24", "::ffff:192.168.1.99/120"},
			Domain:   []string{"example.com"},
		},
	}

	p := NewProxy(nil, &Strategy{Strategy: "rr"}, rules)

	// Exact IP beats CIDR.
	if got := p.findDialer("172.19.0.10:80").name; got != "first" {
		t.Fatalf("findDialer(exact IP) = %q, want first", got)
	}
	// Duplicate normalized CIDR: later rule overrides earlier rule.
	if got := p.findDialer("10.0.0.1:80").name; got != "second" {
		t.Fatalf("findDialer(duplicate CIDR) = %q, want second", got)
	}
	// IPv4-mapped IPv6 CIDR normalized to IPv4.
	if got := p.findDialer("192.168.1.20:80").name; got != "second" {
		t.Fatalf("findDialer(mapped v4 CIDR) = %q, want second", got)
	}

	// AddDomainIP stores unmapped IP.
	if err := p.AddDomainIP("a.example.com", netip.MustParseAddr("::ffff:8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	if got := p.findDialer("8.8.8.8:443").name; got != "second" {
		t.Fatalf("findDialer(domain IP) = %q, want second", got)
	}
}
