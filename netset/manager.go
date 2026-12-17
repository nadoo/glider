package netset

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/nadoo/glider/rule"
)

type addressSet interface {
	AddAddr(netip.Addr) error
	AddPrefix(netip.Prefix) error
}

type setPair struct {
	label    string
	ipv4     addressSet
	ipv6     addressSet
	staticV4 []v4Range
	staticV6 []v6Range
}

func (p *setPair) addAddr(ip netip.Addr) error {
	if ip.Is4() {
		return p.ipv4.AddAddr(ip)
	}
	return p.ipv6.AddAddr(ip)
}

func (p *setPair) addPrefix(prefix netip.Prefix) error {
	if prefix.Addr().Is4() {
		return p.ipv4.AddPrefix(prefix)
	}
	return p.ipv6.AddPrefix(prefix)
}

func (p *setPair) containsStatic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		return containsV4(p.staticV4, ip)
	}
	return containsV6(p.staticV6, ip)
}

type backend interface {
	IPSetPair(name string) (*setPair, error)
	NFTSetPair(config nftSetConfig) (*setPair, error)
	Close() error
}

// Manager manages the ipset and nftables sets associated with rules.
type Manager struct {
	backend    backend
	domainSets map[string][]*setPair
	pairs      map[string]*setPair
}

// NewManager creates and populates all sets configured by rules.
func NewManager(rules []*rule.Config) (*Manager, error) {
	if !hasSetConfig(rules) {
		return nil, nil
	}

	b, err := newBackend()
	if err != nil {
		return nil, err
	}
	return newManager(rules, b)
}

type staticBuilder struct {
	pair *setPair
	v4   []v4Range
	v6   []v6Range
}

func newManager(rules []*rule.Config, b backend) (*Manager, error) {
	m := &Manager{
		backend:    b,
		domainSets: make(map[string][]*setPair),
		pairs:      make(map[string]*setPair),
	}

	var builders []*staticBuilder
	builderByPair := make(map[*setPair]*staticBuilder)
	getBuilder := func(pair *setPair) *staticBuilder {
		if sb, ok := builderByPair[pair]; ok {
			return sb
		}
		sb := &staticBuilder{pair: pair}
		builderByPair[pair] = sb
		builders = append(builders, sb)
		return sb
	}

	for _, config := range rules {
		if err := m.addRule(config, getBuilder); err != nil {
			return nil, errors.Join(err, b.Close())
		}
	}

	for _, sb := range builders {
		if err := populateStaticSet(sb); err != nil {
			return nil, errors.Join(err, b.Close())
		}
	}

	return m, nil
}

func hasSetConfig(rules []*rule.Config) bool {
	for _, config := range rules {
		if config.IPSet != "" || config.NFTSet != "" {
			return true
		}
	}
	return false
}

func (m *Manager) addRule(config *rule.Config, getBuilder func(*setPair) *staticBuilder) error {
	pairs := make([]*setPair, 0, 2)

	if config.IPSet != "" {
		pair, err := m.pair("ipset:"+config.IPSet, func() (*setPair, error) {
			return m.backend.IPSetPair(config.IPSet)
		})
		if err != nil {
			return fmt.Errorf("rule %q: initialize ipset %q: %w", config.RulePath, config.IPSet, err)
		}
		pairs = append(pairs, pair)
	}

	if config.NFTSet != "" {
		nftConfig, err := parseNFTSetConfig(config.NFTSet)
		if err != nil {
			return fmt.Errorf("rule %q: %w", config.RulePath, err)
		}
		pair, err := m.pair("nftset:"+nftConfig.key(), func() (*setPair, error) {
			return m.backend.NFTSetPair(nftConfig)
		})
		if err != nil {
			return fmt.Errorf("rule %q: initialize nftset %q: %w", config.RulePath, nftConfig.key(), err)
		}
		pairs = append(pairs, pair)
	}

	for _, domain := range config.Domain {
		domain = normalizeDomain(domain)
		if domain == "" {
			continue
		}
		// Match rule.Proxy semantics: later rules override earlier ones, and a rule
		// without sets (pairs == nil) shadows parent domain rules.
		m.domainSets[domain] = pairs
	}

	if len(pairs) == 0 {
		return nil
	}

	for _, item := range config.IP {
		ip, err := netip.ParseAddr(item)
		if err != nil {
			return fmt.Errorf("rule %q: parse set IP %q: %w", config.RulePath, item, err)
		}
		ip = ip.Unmap()
		for _, pair := range pairs {
			sb := getBuilder(pair)
			if ip.Is4() {
				sb.v4 = append(sb.v4, addrToV4Range(ip))
			} else {
				sb.v6 = append(sb.v6, addrToV6Range(ip))
			}
		}
	}

	for _, item := range config.CIDR {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return fmt.Errorf("rule %q: parse set CIDR %q: %w", config.RulePath, item, err)
		}
		prefix = normalizePrefix(prefix)
		for _, pair := range pairs {
			sb := getBuilder(pair)
			if prefix.Addr().Is4() {
				sb.v4 = append(sb.v4, prefixToV4Range(prefix))
			} else {
				sb.v6 = append(sb.v6, prefixToV6Range(prefix))
			}
		}
	}

	return nil
}

func populateStaticSet(sb *staticBuilder) error {
	sb.pair.staticV4 = mergeV4Ranges(sb.v4)
	sb.pair.staticV6 = mergeV6Ranges(sb.v6)

	var prefixes []netip.Prefix
	for _, r := range sb.pair.staticV4 {
		prefixes = appendV4Prefixes(prefixes, r)
	}
	for _, r := range sb.pair.staticV6 {
		prefixes = appendV6Prefixes(prefixes, r)
	}

	for _, p := range prefixes {
		if p.IsSingleIP() {
			if err := sb.pair.addAddr(p.Addr()); err != nil {
				return fmt.Errorf("add IP %q to %s: %w", p.Addr(), sb.pair.label, err)
			}
			continue
		}
		if err := sb.pair.addPrefix(p); err != nil {
			return fmt.Errorf("add CIDR %q to %s: %w", p, sb.pair.label, err)
		}
	}
	return nil
}

func (m *Manager) pair(key string, create func() (*setPair, error)) (*setPair, error) {
	if pair, ok := m.pairs[key]; ok {
		return pair, nil
	}
	pair, err := create()
	if err != nil {
		return nil, err
	}
	m.pairs[key] = pair
	return pair, nil
}

// AddDomainIP updates all sets associated with the most specific matching domain rule.
func (m *Manager) AddDomainIP(domain string, ip netip.Addr) error {
	if !ip.IsValid() {
		return errors.New("netset: invalid DNS answer address")
	}

	domain = normalizeDomain(domain)
	pairs := m.findDomainSets(domain)
	if len(pairs) == 0 {
		return nil
	}

	ip = ip.Unmap()
	var errs []error
	for _, pair := range pairs {
		if pair.containsStatic(ip) {
			continue
		}
		if err := pair.addAddr(ip); err != nil {
			errs = append(errs, fmt.Errorf("add DNS answer %s for %q to %s: %w", ip, domain, pair.label, err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) findDomainSets(domain string) []*setPair {
	for domain != "" {
		if pairs, ok := m.domainSets[domain]; ok {
			return pairs
		}
		_, rest, ok := strings.Cut(domain, ".")
		if !ok {
			break
		}
		domain = rest
	}
	return nil
}

// Close closes all netlink sockets owned by the manager.
func (m *Manager) Close() error {
	if m == nil || m.backend == nil {
		return nil
	}
	return m.backend.Close()
}
