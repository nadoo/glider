package netset

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/nadoo/glider/rule"
)

func TestNewManagerWithoutSetConfig(t *testing.T) {
	manager, err := NewManager([]*rule.Config{{RulePath: "empty.rule"}})
	if err != nil {
		t.Fatal(err)
	}
	if manager != nil {
		t.Fatal("NewManager returned a manager without set configuration")
	}
}

func TestManagerPopulatesAndUpdatesBothBackends(t *testing.T) {
	b := newFakeBackend()
	manager, err := newManager([]*rule.Config{{
		RulePath: "office.rule",
		IPSet:    "legacy",
		NFTSet:   "custom/proxy",
		Domain:   []string{"example.com"},
		IP:       []string{"1.1.1.1", "2001:db8::1"},
		CIDR:     []string{"192.0.2.0/24", "2001:db8:1::/48"},
	}}, b)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(b.ipsetCalls, []string{"legacy"}) {
		t.Fatalf("ipset calls = %v", b.ipsetCalls)
	}
	if !reflect.DeepEqual(b.nftsetCalls, []string{"inet/custom/proxy"}) {
		t.Fatalf("nftset calls = %v", b.nftsetCalls)
	}

	assertTargetValues(t, b.pairs["ipset:legacy"], []string{"1.1.1.1"}, []string{"2001:db8::1"}, []string{"192.0.2.0/24"}, []string{"2001:db8:1::/48"})
	assertTargetValues(t, b.pairs["nftset:inet/custom/proxy"], []string{"1.1.1.1"}, []string{"2001:db8::1"}, []string{"192.0.2.0/24"}, []string{"2001:db8:1::/48"})

	if err := manager.AddDomainIP("www.example.com", netip.MustParseAddr("198.51.100.8")); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddDomainIP("www.example.com", netip.MustParseAddr("2001:db8::8")); err != nil {
		t.Fatal(err)
	}

	assertTargetValues(t, b.pairs["ipset:legacy"], []string{"1.1.1.1", "198.51.100.8"}, []string{"2001:db8::1", "2001:db8::8"}, []string{"192.0.2.0/24"}, []string{"2001:db8:1::/48"})
	assertTargetValues(t, b.pairs["nftset:inet/custom/proxy"], []string{"1.1.1.1", "198.51.100.8"}, []string{"2001:db8::1", "2001:db8::8"}, []string{"192.0.2.0/24"}, []string{"2001:db8:1::/48"})

	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if b.closeCalls != 1 {
		t.Fatalf("close calls = %d", b.closeCalls)
	}
}

func TestManagerDeduplicatesPairsAndDomainMatches(t *testing.T) {
	b := newFakeBackend()
	manager, err := newManager([]*rule.Config{
		{RulePath: "parent.rule", IPSet: "shared", Domain: []string{"example.com"}},
		{RulePath: "exact.rule", IPSet: "shared", Domain: []string{"www.example.com"}},
	}, b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.ipsetCalls, []string{"shared"}) {
		t.Fatalf("ipset calls = %v", b.ipsetCalls)
	}

	if err := manager.AddDomainIP("www.example.com", netip.MustParseAddr("203.0.113.1")); err != nil {
		t.Fatal(err)
	}
	if got := addrStrings(b.pairs["ipset:shared"].ipv4.(*fakeAddressSet).addrs); !reflect.DeepEqual(got, []string{"203.0.113.1"}) {
		t.Fatalf("IPv4 additions = %v", got)
	}
}

func TestManagerClosesBackendOnConfigurationError(t *testing.T) {
	b := newFakeBackend()
	_, err := newManager([]*rule.Config{{RulePath: "bad.rule", NFTSet: "inet//proxy"}}, b)
	if err == nil {
		t.Fatal("newManager succeeded with invalid nftset")
	}
	if b.closeCalls != 1 {
		t.Fatalf("close calls = %d", b.closeCalls)
	}
}

func TestManagerReturnsDynamicUpdateErrors(t *testing.T) {
	b := newFakeBackend()
	manager, err := newManager([]*rule.Config{{RulePath: "office.rule", IPSet: "broken", Domain: []string{"example.com"}}}, b)
	if err != nil {
		t.Fatal(err)
	}
	targetErr := errors.New("add failed")
	b.pairs["ipset:broken"].ipv4.(*fakeAddressSet).addAddrErr = targetErr
	if err := manager.AddDomainIP("example.com", netip.MustParseAddr("192.0.2.1")); !errors.Is(err, targetErr) {
		t.Fatalf("AddDomainIP error = %v", err)
	}
}

func TestManagerMergesOverlappingCIDRsAcrossRules(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		rules := []*rule.Config{
			{RulePath: "a.rule", NFTSet: "glider", CIDR: []string{"172.19.0.0/18"}},
			{RulePath: "b.rule", NFTSet: "glider", CIDR: []string{"172.16.0.0/12", "100.115.155.0/24"}},
			{RulePath: "c.rule", NFTSet: "glider", IP: []string{"172.20.1.1", "10.0.0.1"}, CIDR: []string{"10.0.0.0/24"}},
		}
		if reverse {
			rules[0], rules[1] = rules[1], rules[0]
		}

		b := newFakeBackend()
		if _, err := newManager(rules, b); err != nil {
			t.Fatal(err)
		}

		assertTargetValues(t, b.pairs["nftset:inet/glider/glider"],
			[]string{},
			[]string{},
			[]string{"10.0.0.0/24", "100.115.155.0/24", "172.16.0.0/12"},
			[]string{},
		)
	}
}

func TestManagerKeepsDifferentSetsIndependent(t *testing.T) {
	b := newFakeBackend()
	_, err := newManager([]*rule.Config{
		{RulePath: "a.rule", NFTSet: "setA", CIDR: []string{"172.19.0.0/18"}},
		{RulePath: "b.rule", NFTSet: "setB", CIDR: []string{"172.16.0.0/12"}},
	}, b)
	if err != nil {
		t.Fatal(err)
	}

	assertTargetValues(t, b.pairs["nftset:inet/glider/setA"], []string{}, []string{}, []string{"172.19.0.0/18"}, []string{})
	assertTargetValues(t, b.pairs["nftset:inet/glider/setB"], []string{}, []string{}, []string{"172.16.0.0/12"}, []string{})
}

func TestManagerSkipsDynamicIPCoveredByStaticCIDR(t *testing.T) {
	b := newFakeBackend()
	manager, err := newManager([]*rule.Config{{
		RulePath: "office.rule",
		NFTSet:   "glider",
		Domain:   []string{"example.com"},
		CIDR:     []string{"172.16.0.0/12", "2001:db8::/32"},
	}}, b)
	if err != nil {
		t.Fatal(err)
	}

	if err := manager.AddDomainIP("api.example.com", netip.MustParseAddr("172.19.0.5")); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddDomainIP("api.example.com", netip.MustParseAddr("::ffff:172.19.0.6")); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddDomainIP("api.example.com", netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddDomainIP("api.example.com", netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatal(err)
	}

	assertTargetValues(t, b.pairs["nftset:inet/glider/glider"],
		[]string{"1.1.1.1"},
		[]string{},
		[]string{"172.16.0.0/12"},
		[]string{"2001:db8::/32"},
	)
}

func TestManagerDomainPrecedenceAndNormalization(t *testing.T) {
	b := newFakeBackend()
	manager, err := newManager([]*rule.Config{
		{RulePath: "parent.rule", NFTSet: "setA", Domain: []string{"Example.COM."}},
		{RulePath: "override.rule", NFTSet: "setB", Domain: []string{"example.com"}},
		{RulePath: "direct-sub.rule", Domain: []string{"direct.example.com"}},
		{RulePath: "other-sub.rule", NFTSet: "setC", Domain: []string{"sub.example.com"}},
	}, b)
	if err != nil {
		t.Fatal(err)
	}

	// Same domain overridden by later rule -> only setB receives it.
	if err := manager.AddDomainIP("WWW.EXAMPLE.COM.", netip.MustParseAddr("198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	// Subdomain rule without sets shadows parent setB.
	if err := manager.AddDomainIP("direct.example.com", netip.MustParseAddr("198.51.100.2")); err != nil {
		t.Fatal(err)
	}
	// Most specific subdomain rule wins over parent.
	if err := manager.AddDomainIP("a.sub.example.com", netip.MustParseAddr("198.51.100.3")); err != nil {
		t.Fatal(err)
	}

	assertTargetValues(t, b.pairs["nftset:inet/glider/setA"], []string{}, []string{}, []string{}, []string{})
	assertTargetValues(t, b.pairs["nftset:inet/glider/setB"], []string{"198.51.100.1"}, []string{}, []string{}, []string{})
	assertTargetValues(t, b.pairs["nftset:inet/glider/setC"], []string{"198.51.100.3"}, []string{}, []string{}, []string{})
}

func assertTargetValues(t *testing.T, pair *setPair, ipv4, ipv6, cidr4, cidr6 []string) {
	t.Helper()
	v4 := pair.ipv4.(*fakeAddressSet)
	v6 := pair.ipv6.(*fakeAddressSet)
	if got := addrStrings(v4.addrs); !reflect.DeepEqual(got, ipv4) {
		t.Fatalf("IPv4 additions = %v, want %v", got, ipv4)
	}
	if got := addrStrings(v6.addrs); !reflect.DeepEqual(got, ipv6) {
		t.Fatalf("IPv6 additions = %v, want %v", got, ipv6)
	}
	if got := prefixStrings(v4.prefixes); !reflect.DeepEqual(got, cidr4) {
		t.Fatalf("IPv4 prefixes = %v, want %v", got, cidr4)
	}
	if got := prefixStrings(v6.prefixes); !reflect.DeepEqual(got, cidr6) {
		t.Fatalf("IPv6 prefixes = %v, want %v", got, cidr6)
	}
}

func addrStrings(addrs []netip.Addr) []string {
	values := make([]string, len(addrs))
	for i, addr := range addrs {
		values[i] = addr.String()
	}
	return values
}

func prefixStrings(prefixes []netip.Prefix) []string {
	values := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		values[i] = prefix.String()
	}
	return values
}

type fakeBackend struct {
	pairs       map[string]*setPair
	ipsetCalls  []string
	nftsetCalls []string
	closeCalls  int
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{pairs: make(map[string]*setPair)}
}

func (b *fakeBackend) IPSetPair(name string) (*setPair, error) {
	b.ipsetCalls = append(b.ipsetCalls, name)
	pair := newFakePair("ipset " + name)
	b.pairs["ipset:"+name] = pair
	return pair, nil
}

func (b *fakeBackend) NFTSetPair(config nftSetConfig) (*setPair, error) {
	b.nftsetCalls = append(b.nftsetCalls, config.key())
	pair := newFakePair("nftset " + config.key())
	b.pairs["nftset:"+config.key()] = pair
	return pair, nil
}

func (b *fakeBackend) Close() error {
	b.closeCalls++
	return nil
}

func newFakePair(label string) *setPair {
	return &setPair{label: label, ipv4: &fakeAddressSet{}, ipv6: &fakeAddressSet{}}
}

type fakeAddressSet struct {
	addrs      []netip.Addr
	prefixes   []netip.Prefix
	addAddrErr error
}

func (s *fakeAddressSet) AddAddr(ip netip.Addr) error {
	if s.addAddrErr != nil {
		return s.addAddrErr
	}
	s.addrs = append(s.addrs, ip)
	return nil
}

func (s *fakeAddressSet) AddPrefix(prefix netip.Prefix) error {
	s.prefixes = append(s.prefixes, prefix)
	return nil
}
