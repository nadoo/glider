package socks

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestParseAddrAndAddrMethods(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantATyp byte
		wantStr  string
		wantNil  bool
	}{
		{name: "ipv4", input: "1.2.3.4:80", wantATyp: ATypIP4, wantStr: "1.2.3.4:80"},
		{name: "ipv4 port 0", input: "127.0.0.1:0", wantATyp: ATypIP4, wantStr: "127.0.0.1:0"},
		{name: "ipv4 max port", input: "192.168.0.1:65535", wantATyp: ATypIP4, wantStr: "192.168.0.1:65535"},
		{name: "ipv6", input: "[2001:db8::1]:443", wantATyp: ATypIP6, wantStr: "[2001:db8::1]:443"},
		{name: "ipv4 mapped ipv6", input: "[::ffff:1.2.3.4]:8080", wantATyp: ATypIP6, wantStr: "1.2.3.4:8080"},
		{name: "domain", input: "example.com:8443", wantATyp: ATypDomain, wantStr: "example.com:8443"},
		{name: "empty host", input: ":53", wantATyp: ATypDomain, wantStr: ":53"},
		{name: "max domain 255", input: strings.Repeat("a", 255) + ":80", wantATyp: ATypDomain, wantStr: strings.Repeat("a", 255) + ":80"},
		{name: "domain too long", input: strings.Repeat("a", 256) + ":80", wantNil: true},
		{name: "missing port", input: "example.com", wantNil: true},
		{name: "non numeric port", input: "example.com:abc", wantNil: true},
		{name: "port overflow", input: "example.com:65536", wantNil: true},
		{name: "negative port", input: "example.com:-1", wantNil: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := ParseAddr(tc.input)
			if tc.wantNil {
				if addr != nil {
					t.Fatalf("ParseAddr(%q) = %v, want nil", tc.input, addr)
				}
				return
			}
			if addr == nil {
				t.Fatalf("ParseAddr(%q) = nil, want non-nil", tc.input)
			}
			if addr[0] != tc.wantATyp {
				t.Fatalf("atyp = %d, want %d", addr[0], tc.wantATyp)
			}
			if got := addr.String(); got != tc.wantStr {
				t.Fatalf("String() = %q, want %q", got, tc.wantStr)
			}
			if got := addr.Network(); got != "socks" {
				t.Fatalf("Network() = %q, want %q", got, "socks")
			}
		})
	}

	if got := (Addr{0x7f}).String(); got != ":" {
		t.Fatalf("unknown atyp String() = %q, want %q", got, ":")
	}
}

func TestSplitAddr(t *testing.T) {
	ip4 := ParseAddr("10.0.0.1:1080")
	ip6 := ParseAddr("[2001:db8::2]:443")
	dom := ParseAddr("sub.example.com:80")

	tests := []struct {
		name string
		raw  []byte
		want Addr
	}{
		{name: "ipv4 with trailing", raw: append(slicesClone(ip4), 1, 2, 3), want: ip4},
		{name: "ipv6 with trailing", raw: append(slicesClone(ip6), 9, 8), want: ip6},
		{name: "domain with trailing", raw: append(slicesClone(dom), 'x'), want: dom},
		{name: "empty", raw: nil, want: nil},
		{name: "domain header too short", raw: []byte{ATypDomain}, want: nil},
		{name: "domain truncated", raw: ip4[:3], want: nil},
		{name: "ipv4 truncated", raw: []byte{ATypIP4, 1, 2, 3}, want: nil},
		{name: "ipv6 truncated", raw: ip6[:len(ip6)-1], want: nil},
		{name: "unknown atyp", raw: []byte{99, 1, 2, 3, 4}, want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SplitAddr(tc.raw)
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("SplitAddr(%x) = %x, want %x", tc.raw, got, tc.want)
			}
		})
	}
}

func TestReadAddr(t *testing.T) {
	for _, s := range []string{"1.2.3.4:80", "[2001:db8::1]:443", "example.com:8080"} {
		want := ParseAddr(s)
		r := bytes.NewReader(append(slicesClone(want), 'x', 'y'))
		got, err := ReadAddr(r)
		if err != nil {
			t.Fatalf("ReadAddr(%q) error = %v", s, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadAddr(%q) = %x, want %x", s, got, want)
		}
		if r.Len() != 2 {
			t.Fatalf("remaining bytes = %d, want 2", r.Len())
		}
	}

	errTests := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{name: "eof", raw: nil, wantErr: io.EOF},
		{name: "domain missing len", raw: []byte{ATypDomain}, wantErr: io.EOF},
		{name: "domain truncated", raw: []byte{ATypDomain, 4, 'a', 'b'}, wantErr: io.ErrUnexpectedEOF},
		{name: "ipv4 truncated", raw: []byte{ATypIP4, 1, 2}, wantErr: io.ErrUnexpectedEOF},
		{name: "ipv6 truncated", raw: []byte{ATypIP6, 1, 2, 3}, wantErr: io.ErrUnexpectedEOF},
		{name: "unknown atyp", raw: []byte{0x99, 1, 2}, wantErr: Errors[8]},
	}

	for _, tc := range errTests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadAddr(bytes.NewReader(tc.raw))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadAddr error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func slicesClone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
