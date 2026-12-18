package netset

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestMergeV4Prefixes(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		cidrs []string
		want  []string
	}{
		{
			name:  "subset before superset",
			cidrs: []string{"172.19.0.0/18", "172.16.0.0/12"},
			want:  []string{"172.16.0.0/12"},
		},
		{
			name:  "superset before subset",
			cidrs: []string{"172.16.0.0/12", "172.19.0.0/18"},
			want:  []string{"172.16.0.0/12"},
		},
		{
			name:  "adjacent aligned merge",
			cidrs: []string{"192.168.18.0/24", "192.168.19.0/24"},
			want:  []string{"192.168.18.0/23"},
		},
		{
			name:  "adjacent non-power-of-two split cleanly",
			cidrs: []string{"10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"},
			want:  []string{"10.0.1.0/24", "10.0.2.0/23"},
		},
		{
			name:  "ip covered by cidr and unmasked cidr",
			addrs: []string{"1.2.3.4", "::ffff:1.2.3.5"},
			cidrs: []string{"1.2.3.99/24", "::ffff:1.2.3.0/120"},
			want:  []string{"1.2.3.0/24"},
		},
		{
			name:  "boundaries 0.0.0.0/0 and 255.255.255.255/32",
			addrs: []string{"255.255.255.255"},
			cidrs: []string{"0.0.0.0/0"},
			want:  []string{"0.0.0.0/0"},
		},
		{
			name:  "adjacent 255.255.255.254 and 255.255.255.255",
			addrs: []string{"255.255.255.254", "255.255.255.255"},
			want:  []string{"255.255.255.254/31"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var ranges []v4Range
			for _, s := range test.addrs {
				ranges = append(ranges, addrToV4Range(netip.MustParseAddr(s).Unmap()))
			}
			for _, s := range test.cidrs {
				ranges = append(ranges, prefixToV4Range(normalizePrefix(netip.MustParsePrefix(s))))
			}
			merged := mergeV4Ranges(ranges)
			var got []netip.Prefix
			for _, r := range merged {
				got = appendV4Prefixes(got, r)
			}
			if gotStr := prefixStrings(got); !reflect.DeepEqual(gotStr, test.want) {
				t.Fatalf("merged prefixes = %v, want %v", gotStr, test.want)
			}
		})
	}
}

func TestMergeV6Prefixes(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		cidrs []string
		want  []string
	}{
		{
			name:  "subset and superset",
			cidrs: []string{"2001:db8:1::/48", "2001:db8::/32"},
			want:  []string{"2001:db8::/32"},
		},
		{
			name:  "adjacent 64 boundary",
			cidrs: []string{"2001:db8:0:2::/64", "2001:db8:0:3::/64"},
			want:  []string{"2001:db8:0:2::/63"},
		},
		{
			name:  "adjacent non-power-of-two",
			cidrs: []string{"2001:db8::1/128", "2001:db8::2/128", "2001:db8::3/128"},
			want:  []string{"2001:db8::1/128", "2001:db8::2/127"},
		},
		{
			name:  "ip covered by cidr and unmasked",
			addrs: []string{"2001:db8::42"},
			cidrs: []string{"2001:db8::99/64"},
			want:  []string{"2001:db8::/64"},
		},
		{
			name:  "upper half 8000::/1 and max ipv6",
			addrs: []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
			cidrs: []string{"8000::/1"},
			want:  []string{"8000::/1"},
		},
		{
			name:  "full ::/0",
			addrs: []string{"2001:db8::1"},
			cidrs: []string{"::/0"},
			want:  []string{"::/0"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var ranges []v6Range
			for _, s := range test.addrs {
				ranges = append(ranges, addrToV6Range(netip.MustParseAddr(s)))
			}
			for _, s := range test.cidrs {
				ranges = append(ranges, prefixToV6Range(normalizePrefix(netip.MustParsePrefix(s))))
			}
			merged := mergeV6Ranges(ranges)
			var got []netip.Prefix
			for _, r := range merged {
				got = appendV6Prefixes(got, r)
			}
			if gotStr := prefixStrings(got); !reflect.DeepEqual(gotStr, test.want) {
				t.Fatalf("merged prefixes = %v, want %v", gotStr, test.want)
			}
		})
	}
}

func TestContainsStaticRanges(t *testing.T) {
	v4 := mergeV4Ranges([]v4Range{
		prefixToV4Range(netip.MustParsePrefix("10.0.0.0/24")),
		prefixToV4Range(netip.MustParsePrefix("172.16.0.0/12")),
		addrToV4Range(netip.MustParseAddr("255.255.255.255")),
	})
	for ip, want := range map[string]bool{
		"9.255.255.255":   false,
		"10.0.0.0":        true,
		"10.0.0.255":      true,
		"10.0.1.0":        false,
		"172.19.0.1":      true,
		"172.32.0.0":      false,
		"255.255.255.254": false,
		"255.255.255.255": true,
	} {
		if got := containsV4(v4, netip.MustParseAddr(ip)); got != want {
			t.Fatalf("containsV4(%s) = %v, want %v", ip, got, want)
		}
	}

	v6 := mergeV6Ranges([]v6Range{
		prefixToV6Range(netip.MustParsePrefix("2001:db8::/32")),
		addrToV6Range(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
	})
	for ip, want := range map[string]bool{
		"2001:db7:ffff::1":                        false,
		"2001:db8::":                              true,
		"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff":  true,
		"2001:db9::1":                             false,
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe": false,
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": true,
	} {
		if got := containsV6(v6, netip.MustParseAddr(ip)); got != want {
			t.Fatalf("containsV6(%s) = %v, want %v", ip, got, want)
		}
	}
}
