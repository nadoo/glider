package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nadoo/glider/proxy"
)

type memAddr string

func (a memAddr) Network() string { return "tcp" }
func (a memAddr) String() string  { return string(a) }

type memPipeBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newMemPipeBuf() *memPipeBuf {
	b := &memPipeBuf{}
	b.cond = sync.NewCond(&b.mu)
	return b
}
func (b *memPipeBuf) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.buf) == 0 {
		if b.closed {
			return 0, io.EOF
		}
		b.cond.Wait()
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}
func (b *memPipeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	b.buf = append(b.buf, p...)
	b.cond.Broadcast()
	return len(p), nil
}
func (b *memPipeBuf) Close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

type memPipeConn struct{ r, w *memPipeBuf }

func newBufferedPipe() (net.Conn, net.Conn) {
	c2s, s2c := newMemPipeBuf(), newMemPipeBuf()
	return &memPipeConn{r: s2c, w: c2s}, &memPipeConn{r: c2s, w: s2c}
}
func (c *memPipeConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *memPipeConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *memPipeConn) Close() error                     { c.r.Close(); c.w.Close(); return nil }
func (c *memPipeConn) LocalAddr() net.Addr              { return memAddr("127.0.0.1:443") }
func (c *memPipeConn) RemoteAddr() net.Addr             { return memAddr("127.0.0.1:50000") }
func (c *memPipeConn) SetDeadline(time.Time) error      { return nil }
func (c *memPipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPipeConn) SetWriteDeadline(time.Time) error { return nil }

type mockDialer struct {
	addr string
	dial func(network, addr string) (net.Conn, error)
}

func (d *mockDialer) Addr() string                                { return d.addr }
func (d *mockDialer) Dial(network, addr string) (net.Conn, error) { return d.dial(network, addr) }
func (d *mockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

type mockProxy struct {
	dialer      proxy.Dialer
	recordFalse atomic.Int32
}

func (p *mockProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	c, err := p.dialer.Dial(network, addr)
	return c, p.dialer, err
}
func (p *mockProxy) DialUDP(string, string) (net.PacketConn, proxy.UDPDialer, error) {
	return nil, p.dialer, proxy.ErrNotSupported
}
func (p *mockProxy) NextDialer(string) proxy.Dialer { return p.dialer }
func (p *mockProxy) Record(_ proxy.Dialer, success bool) {
	if !success {
		p.recordFalse.Add(1)
	}
}

func TestUUIDAndAddrHelpers(t *testing.T) {
	// StrToUUID.
	u1, err := StrToUUID("b831381d-6324-4d53-ad4f-8cda48b30811")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := StrToUUID("b831381d63244d53ad4f8cda48b30811")
	if err != nil || u1 != u2 {
		t.Fatalf("UUID mismatch: %x vs %x, err=%v", u1, u2, err)
	}
	uShort1, err := StrToUUID("short-secret")
	if err != nil {
		t.Fatal(err)
	}
	uShort2, err := StrToUUID("short-secret")
	if err != nil || uShort1 != uShort2 || (uShort1[6]>>4) != 5 {
		t.Fatalf("UUIDv5 mapping mismatch: %x", uShort1)
	}
	for _, bad := range []string{"", strings.Repeat("a", 31), strings.Repeat("z", 32)} {
		if _, err := StrToUUID(bad); err == nil {
			t.Fatalf("StrToUUID(%q) succeeded, want error", bad)
		}
	}

	// ParseAddr, ReadAddr, ReadAddrString, AddrString.
	for _, tc := range []struct {
		target string
		atyp   Atyp
	}{
		{"1.2.3.4:80", AtypIP4},
		{"[2001:db8::1]:443", AtypIP6},
		{"example.com:8443", AtypDomain},
	} {
		atyp, addr, port, err := ParseAddr(tc.target)
		if err != nil || atyp != tc.atyp {
			t.Fatalf("ParseAddr(%q) = %v, %v", tc.target, atyp, err)
		}
		var wire bytes.Buffer
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(port))
		wire.Write(pb[:])
		wire.WriteByte(byte(atyp))
		wire.Write(addr)

		got, err := ReadAddrString(&wire)
		if err != nil || got != tc.target {
			t.Fatalf("ReadAddrString = %q, %v (want %q)", got, err, tc.target)
		}
	}

	if _, _, _, err := ParseAddr("no-port"); err == nil {
		t.Fatal("ParseAddr accepted missing port")
	}
	if _, _, _, err := ParseAddr("1.2.3.4:99999"); err == nil {
		t.Fatal("ParseAddr accepted bad port")
	}
	if _, _, _, err := ParseAddr(strings.Repeat("a", 256) + ":80"); err == nil {
		t.Fatal("ParseAddr accepted >255 domain")
	}
	if _, _, _, err := ReadAddr(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAddr(empty) = %v, want EOF", err)
	}
}

func TestVLESSClientServerFallbackAndUoT(t *testing.T) {
	if _, err := NewVLess("://bad", nil, nil); err == nil {
		t.Fatal("NewVLess succeeded with invalid URL")
	}
	if _, err := NewVLess("vless://@127.0.0.1:443", nil, nil); err == nil {
		t.Fatal("NewVLess succeeded with empty UUID")
	}

	dEmpty, err := NewVLessDialer("vless://short-pass@", &mockDialer{addr: "FALLBACK"})
	if err != nil || dEmpty.Addr() != "FALLBACK" {
		t.Fatalf("empty addr = %v, %v", dEmpty, err)
	}

	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	var fallbackSaw string
	pxy := &mockProxy{
		dialer: &mockDialer{
			addr: "CHAINED",
			dial: func(network, addr string) (net.Conn, error) {
				if addr == "fb.local:80" {
					c, s := net.Pipe()
					go func() {
						defer s.Close()
						buf := make([]byte, 128)
						if n, err := s.Read(buf); err == nil && n > 0 {
							fallbackSaw = string(buf[:n])
							_, _ = s.Write([]byte("FB-OK"))
						}
					}()
					return c, nil
				}
				if network == "udp" {
					c, s := net.Pipe()
					go func() {
						defer s.Close()
						pc := NewPktConn(s, &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53})
						buf := make([]byte, 128)
						if n, _, err := pc.ReadFrom(buf); err == nil {
							_, _ = pc.WriteTo(buf[:n], nil)
						}
					}()
					return c, nil
				}
				c, s := net.Pipe()
				go func() {
					defer s.Close()
					buf := make([]byte, 4096)
					if n, err := s.Read(buf); err == nil && n > 0 {
						_, _ = s.Write(buf[:n])
					}
				}()
				return c, nil
			},
		},
	}

	srv, err := NewVLessServer("vless://"+uuid+"@127.0.0.1:443?fallback=fb.local:80", pxy)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	dialer, err := NewVLessDialer("vless://"+uuid+"@127.0.0.1:443", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := newBufferedPipe()
			wg.Go(func() { srv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dialer.Addr() != "127.0.0.1:443" {
		t.Fatalf("Addr() = %q", dialer.Addr())
	}

	// 1. TCP E2E.
	c, err := dialer.Dial("tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "vless-tcp")
	got := make([]byte, 9)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "vless-tcp" {
		t.Fatalf("TCP echo = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	// 2. Non-DIRECT UoT E2E + PktConn short buffer checks.
	pc, err := dialer.DialUDP("udp", "8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte("vless-udp"), nil); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, uaddr, err := pc.ReadFrom(ubuf)
	if err != nil || string(ubuf[:n]) != "vless-udp" || uaddr.String() != "8.8.8.8:53" {
		t.Fatalf("UDP echo = %q, %v, %v", ubuf[:n], uaddr, err)
	}
	if _, _, err := pc.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("PktConn.ReadFrom succeeded with 1-byte buffer")
	}
	pc.Close()
	wg.Wait()

	// 3. Fallback replay on wrong UUID.
	fc1, fc2 := newBufferedPipe()
	wg.Go(func() { srv.Serve(fc2) })
	_, _ = io.WriteString(fc1, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	fbResp := make([]byte, 5)
	if _, err := io.ReadFull(fc1, fbResp); err != nil || string(fbResp) != "FB-OK" {
		t.Fatalf("fallback resp = %q, %v", fbResp, err)
	}
	fc1.Close()
	wg.Wait()
	if fallbackSaw == "" {
		t.Fatal("fallback did not receive headBuf")
	}

	// 4. ClientConn non-zero response addon bytes + invalid version error.
	c1, s1 := newBufferedPipe()
	defer c1.Close()
	defer s1.Close()
	var parsedUUID [16]byte
	parsedUUID, _ = StrToUUID(uuid)
	cc, err := NewClientConn(c1, parsedUUID, "tcp", "1.2.3.4:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s1.Write([]byte{Version, 3, 0xaa, 0xbb, 0xcc, 'O', 'K'})
	var out [2]byte
	if _, err := io.ReadFull(cc, out[:]); err != nil || string(out[:]) != "OK" {
		t.Fatalf("ClientConn with addons = %q, %v", out, err)
	}
	cBad, sBad := newBufferedPipe()
	defer cBad.Close()
	defer sBad.Close()
	ccBad, _ := NewClientConn(cBad, parsedUUID, "tcp", "1.2.3.4:80")
	_, _ = sBad.Write([]byte{99, 0})
	if _, err := ccBad.Read(out[:]); err == nil {
		t.Fatal("ClientConn accepted bad response version")
	}
}
