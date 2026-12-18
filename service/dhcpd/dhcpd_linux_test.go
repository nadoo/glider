//go:build linux

package dhcpd

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPoolAndHelpers(t *testing.T) {
	// ipv4ToNum & numToIPv4 round-trip.
	addr := netip.MustParseAddr("192.168.10.42")
	if got := numToIPv4(ipv4ToNum(addr)); got != addr {
		t.Fatalf("numToIPv4(ipv4ToNum(%s)) = %s", addr, got)
	}

	// RFC 1071 IPv4 header checksum check: zero checksum over valid header = 0.
	hdr := []byte{0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7}
	if got := checksum(hdr); got != 0 {
		t.Fatalf("checksum(valid IPv4 header) = 0x%04x, want 0", got)
	}

	// Invalid pool bounds.
	if _, err := NewPool(time.Minute, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("192.168.1.2")); err == nil {
		t.Fatal("NewPool accepted 0.0.0.0")
	}
	if _, err := NewPool(time.Minute, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")); err == nil {
		t.Fatal("NewPool accepted IPv6")
	}
	if _, err := NewPool(time.Minute, netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.5")); err == nil {
		t.Fatal("NewPool accepted start > end")
	}

	// Valid pool lease, static lease, renewal, release, and exhaustion.
	pool, err := NewPool(time.Minute, netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.11"))
	if err != nil {
		t.Fatal(err)
	}

	macStatic := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	macDyn := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	macExtra := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x03}

	pool.LeaseStaticIP(macStatic, netip.MustParseAddr("192.168.1.10"))
	if ip, err := pool.LeaseIP(macStatic, netip.Addr{}); err != nil || ip != netip.MustParseAddr("192.168.1.10") {
		t.Fatalf("LeaseIP(static) = %v, %v", ip, err)
	}
	// Static lease is ignored by ReleaseIP.
	pool.ReleaseIP(macStatic)

	dynIP, err := pool.LeaseIP(macDyn, netip.MustParseAddr("192.168.1.11"))
	if err != nil || dynIP != netip.MustParseAddr("192.168.1.11") {
		t.Fatalf("LeaseIP(dyn) = %v, %v", dynIP, err)
	}
	// Pool now full.
	if _, err := pool.LeaseIP(macExtra, netip.Addr{}); err == nil {
		t.Fatal("LeaseIP succeeded when pool exhausted")
	}
	// Release dynamic IP allows macExtra to lease.
	pool.ReleaseIP(macDyn)
	if ip, err := pool.LeaseIP(macExtra, netip.Addr{}); err != nil || ip != netip.MustParseAddr("192.168.1.11") {
		t.Fatalf("LeaseIP after release = %v, %v", ip, err)
	}
}
