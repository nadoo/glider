package socks4

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/nadoo/glider/proxy"
)

type mockDialer struct {
	addr string
	dial func(network, addr string) (net.Conn, error)
}

func (d *mockDialer) Addr() string                                { return d.addr }
func (d *mockDialer) Dial(network, addr string) (net.Conn, error) { return d.dial(network, addr) }
func (d *mockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

func TestSOCKS4And4a(t *testing.T) {
	if _, err := NewSOCKS4("://bad", nil); err == nil {
		t.Fatal("NewSOCKS4 succeeded with invalid URL")
	}

	dEmpty, err := NewSocks4Dialer("socks4://", &mockDialer{addr: "UP"})
	if err != nil || dEmpty.Addr() != "UP" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	// Reject unsupported networks & invalid targets.
	d4, err := NewSocks4Dialer("socks4://127.0.0.1:1080", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) { c, s := net.Pipe(); s.Close(); return c, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if d4.Addr() != "127.0.0.1:1080" {
		t.Fatalf("Addr() = %q", d4.Addr())
	}
	if _, err := d4.Dial("tcp6", "1.2.3.4:80"); err == nil {
		t.Fatal("Dial(tcp6) unexpectedly succeeded")
	}
	if _, err := d4.Dial("tcp", "bad-addr"); err == nil {
		t.Fatal("Dial(bad-addr) unexpectedly succeeded")
	}
	if _, err := d4.Dial("tcp", "1.2.3.4:99999"); err == nil {
		t.Fatal("Dial(bad-port) unexpectedly succeeded")
	}
	if _, err := d4.Dial("tcp", "[2001:db8::1]:80"); err == nil {
		t.Fatal("Dial(ipv6) unexpectedly succeeded")
	}

	// Test socks4 IPv4 request + socks4a domain request + echo.
	for _, tc := range []struct {
		name   string
		scheme string
		target string
		wantIP []byte
		wantDN string
	}{
		{"socks4 ipv4", "socks4://127.0.0.1:1080", "93.184.216.34:443", []byte{93, 184, 216, 34}, ""},
		{"socks4a domain", "socks4a://127.0.0.1:1080", "example.com:443", []byte{0, 0, 0, 1}, "example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotReq []byte
			d, err := NewSocks4Dialer(tc.scheme, &mockDialer{
				addr: "PIPE",
				dial: func(string, string) (net.Conn, error) {
					c, s := net.Pipe()
					go func() {
						defer s.Close()
						buf := make([]byte, 256)
						n, err := s.Read(buf)
						if err != nil {
							return
						}
						gotReq = append([]byte(nil), buf[:n]...)
						_, _ = s.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0})
						_, _ = io.Copy(s, s)
					}()
					return c, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			c, err := d.Dial("tcp4", tc.target)
			if err != nil {
				t.Fatalf("Dial error = %v", err)
			}
			defer c.Close()

			if gotReq[0] != Version || gotReq[1] != ConnectCommand || binary.BigEndian.Uint16(gotReq[2:4]) != 443 {
				t.Fatalf("unexpected SOCKS4 header: %x", gotReq)
			}
			if !bytes.Equal(gotReq[4:8], tc.wantIP) || gotReq[8] != 0 {
				t.Fatalf("unexpected IP/userid: %x", gotReq)
			}
			if tc.wantDN != "" {
				if string(gotReq[9:len(gotReq)-1]) != tc.wantDN || gotReq[len(gotReq)-1] != 0 {
					t.Fatalf("unexpected socks4a domain: %x", gotReq[9:])
				}
			}

			if _, err := io.WriteString(c, "ok"); err != nil {
				t.Fatal(err)
			}
			rb := make([]byte, 2)
			if _, err := io.ReadFull(c, rb); err != nil || string(rb) != "ok" {
				t.Fatalf("echo = %q, %v", rb, err)
			}
		})
	}

	// Test all SOCKS4 server error codes and truncated reply.
	for _, rep := range []byte{0x5b, 0x5c, 0x5d, 0x99} {
		d, _ := NewSocks4Dialer("socks4://127.0.0.1:1080", &mockDialer{
			addr: "PIPE",
			dial: func(string, string) (net.Conn, error) {
				c, s := net.Pipe()
				go func() {
					defer s.Close()
					_, _ = s.Read(make([]byte, 32))
					_, _ = s.Write([]byte{0x00, rep, 0, 0, 0, 0, 0, 0})
				}()
				return c, nil
			},
		})
		if _, err := d.Dial("tcp", "1.2.3.4:80"); err == nil {
			t.Fatalf("rep=0x%x unexpectedly succeeded", rep)
		}
	}
}
