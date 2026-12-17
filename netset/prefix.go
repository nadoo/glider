package netset

import (
	"cmp"
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

type v4Range struct {
	start uint32
	end   uint32
}

func addrToV4Range(ip netip.Addr) v4Range {
	v := binary.BigEndian.Uint32(ip.AsSlice())
	return v4Range{start: v, end: v}
}

func prefixToV4Range(p netip.Prefix) v4Range {
	p = p.Masked()
	start := binary.BigEndian.Uint32(p.Addr().AsSlice())
	hostBits := 32 - p.Bits()
	if hostBits == 32 {
		return v4Range{start: 0, end: math.MaxUint32}
	}
	mask := uint32((uint64(1) << hostBits) - 1)
	return v4Range{start: start, end: start | mask}
}

func mergeV4Ranges(ranges []v4Range) []v4Range {
	if len(ranges) == 0 {
		return nil
	}
	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b v4Range) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return cmp.Compare(a.end, b.end)
	})

	merged := make([]v4Range, 0, len(sorted))
	cur := sorted[0]
	for _, r := range sorted[1:] {
		if r.start <= cur.end || (cur.end < math.MaxUint32 && r.start == cur.end+1) {
			if r.end > cur.end {
				cur.end = r.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = r
	}
	return append(merged, cur)
}

func appendV4Prefixes(out []netip.Prefix, r v4Range) []netip.Prefix {
	cur := uint64(r.start)
	last := uint64(r.end)
	for cur <= last {
		remaining := last - cur + 1
		maxSizeBits := bits.Len64(remaining) - 1
		maxAlignBits := 32
		if cur != 0 {
			maxAlignBits = bits.TrailingZeros64(cur)
		}
		hostBits := min(maxAlignBits, maxSizeBits)
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(cur))
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(buf), 32-hostBits))
		cur += uint64(1) << hostBits
	}
	return out
}

func containsV4(ranges []v4Range, ip netip.Addr) bool {
	v := binary.BigEndian.Uint32(ip.AsSlice())
	i := sort.Search(len(ranges), func(i int) bool {
		return ranges[i].end >= v
	})
	return i < len(ranges) && ranges[i].start <= v
}

type uint128 struct {
	hi uint64
	lo uint64
}

func fromAddr6(ip netip.Addr) uint128 {
	b := ip.As16()
	return uint128{
		hi: binary.BigEndian.Uint64(b[:8]),
		lo: binary.BigEndian.Uint64(b[8:]),
	}
}

func toAddr6(u uint128) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], u.hi)
	binary.BigEndian.PutUint64(b[8:], u.lo)
	return netip.AddrFrom16(b)
}

func (u uint128) cmp(other uint128) int {
	if u.hi != other.hi {
		return cmp.Compare(u.hi, other.hi)
	}
	return cmp.Compare(u.lo, other.lo)
}

func (u uint128) add1() (uint128, bool) {
	lo, carry := bits.Add64(u.lo, 1, 0)
	hi, overflow := bits.Add64(u.hi, 0, carry)
	return uint128{hi: hi, lo: lo}, overflow == 0
}

func (u uint128) sub(other uint128) uint128 {
	lo, borrow := bits.Sub64(u.lo, other.lo, 0)
	hi, _ := bits.Sub64(u.hi, other.hi, borrow)
	return uint128{hi: hi, lo: lo}
}

func (u uint128) trailingZeros() int {
	if u.lo != 0 {
		return bits.TrailingZeros64(u.lo)
	}
	if u.hi != 0 {
		return 64 + bits.TrailingZeros64(u.hi)
	}
	return 128
}

func (u uint128) bitLen() int {
	if u.hi != 0 {
		return 64 + bits.Len64(u.hi)
	}
	return bits.Len64(u.lo)
}

func (u uint128) addPow2(k int) (uint128, bool) {
	if k >= 128 {
		return uint128{}, false
	}
	if k < 64 {
		lo, carry := bits.Add64(u.lo, uint64(1)<<k, 0)
		hi, overflow := bits.Add64(u.hi, 0, carry)
		return uint128{hi: hi, lo: lo}, overflow == 0
	}
	hi, overflow := bits.Add64(u.hi, uint64(1)<<(k-64), 0)
	return uint128{hi: hi, lo: u.lo}, overflow == 0
}

type v6Range struct {
	start uint128
	end   uint128
}

func addrToV6Range(ip netip.Addr) v6Range {
	v := fromAddr6(ip)
	return v6Range{start: v, end: v}
}

func prefixToV6Range(p netip.Prefix) v6Range {
	p = p.Masked()
	start := fromAddr6(p.Addr())
	hostBits := 128 - p.Bits()
	switch {
	case hostBits == 0:
		return v6Range{start: start, end: start}
	case hostBits == 128:
		return v6Range{
			start: uint128{},
			end:   uint128{hi: math.MaxUint64, lo: math.MaxUint64},
		}
	case hostBits == 64:
		return v6Range{
			start: start,
			end:   uint128{hi: start.hi, lo: math.MaxUint64},
		}
	case hostBits < 64:
		mask := (uint64(1) << hostBits) - 1
		return v6Range{
			start: start,
			end:   uint128{hi: start.hi, lo: start.lo | mask},
		}
	default:
		mask := (uint64(1) << (hostBits - 64)) - 1
		return v6Range{
			start: start,
			end:   uint128{hi: start.hi | mask, lo: math.MaxUint64},
		}
	}
}

func mergeV6Ranges(ranges []v6Range) []v6Range {
	if len(ranges) == 0 {
		return nil
	}
	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b v6Range) int {
		if c := a.start.cmp(b.start); c != 0 {
			return c
		}
		return a.end.cmp(b.end)
	})

	merged := make([]v6Range, 0, len(sorted))
	cur := sorted[0]
	for _, r := range sorted[1:] {
		adjacent := false
		if next, ok := cur.end.add1(); ok && r.start == next {
			adjacent = true
		}
		if r.start.cmp(cur.end) <= 0 || adjacent {
			if r.end.cmp(cur.end) > 0 {
				cur.end = r.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = r
	}
	return append(merged, cur)
}

func appendV6Prefixes(out []netip.Prefix, r v6Range) []netip.Prefix {
	fullEnd := uint128{hi: math.MaxUint64, lo: math.MaxUint64}
	if r.start == (uint128{}) && r.end == fullEnd {
		return append(out, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}

	cur := r.start
	for cur.cmp(r.end) <= 0 {
		diff := r.end.sub(cur)
		count, ok := diff.add1()
		if !ok {
			break
		}
		maxSizeBits := count.bitLen() - 1
		maxAlignBits := cur.trailingZeros()
		hostBits := min(maxAlignBits, maxSizeBits)
		out = append(out, netip.PrefixFrom(toAddr6(cur), 128-hostBits))
		next, ok := cur.addPow2(hostBits)
		if !ok {
			break
		}
		cur = next
	}
	return out
}

func containsV6(ranges []v6Range, ip netip.Addr) bool {
	v := fromAddr6(ip)
	i := sort.Search(len(ranges), func(i int) bool {
		return ranges[i].end.cmp(v) >= 0
	})
	return i < len(ranges) && ranges[i].start.cmp(v) <= 0
}
