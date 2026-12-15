package rule

import "testing"

func TestFindDialerMatchesIPv4MappedAddress(t *testing.T) {
	p := NewProxy(nil, &Strategy{}, []*Config{
		{RulePath: "ip", IP: []string{"10.0.0.1"}},
		{RulePath: "cidr", CIDR: []string{"10.0.0.0/8"}},
	})

	tests := []struct {
		name string
		dst  string
		want *FwdrGroup
	}{
		{"ip rule", "[::ffff:10.0.0.1]:80", p.all[0]},
		{"cidr rule", "[::ffff:10.0.0.2]:80", p.all[1]},
		{"plain ip", "10.0.0.1:80", p.all[0]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.findDialer(tc.dst); got != tc.want {
				t.Errorf("findDialer(%q) = %q, want %q", tc.dst, got.name, tc.want.name)
			}
		})
	}
}
