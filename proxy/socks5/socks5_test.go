package socks5

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nadoo/glider/pkg/socks"
	"github.com/nadoo/glider/proxy"
)

type mockDialer struct {
	addr string
	dial func(network, addr string) (net.Conn, error)
	udp  func(network, addr string) (net.PacketConn, error)
}

func (d *mockDialer) Addr() string { return d.addr }
func (d *mockDialer) Dial(network, addr string) (net.Conn, error) {
	return d.dial(network, addr)
}
func (d *mockDialer) DialUDP(network, addr string) (net.PacketConn, error) {
	if d.udp != nil {
		return d.udp(network, addr)
	}
	return nil, proxy.ErrNotSupported
}

type mockProxy struct {
	dialFn      func(network, addr string) (net.Conn, error)
	dialer      proxy.Dialer
	recordFalse atomic.Int32
}

func (p *mockProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	c, err := p.dialFn(network, addr)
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

type memPipeConn struct {
	r, w *memPipeBuf
}

func newBufferedPipe() (net.Conn, net.Conn) {
	c2s, s2c := newMemPipeBuf(), newMemPipeBuf()
	return &memPipeConn{r: s2c, w: c2s}, &memPipeConn{r: c2s, w: s2c}
}

func (c *memPipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *memPipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *memPipeConn) Close() error                { c.r.Close(); c.w.Close(); return nil }
func (c *memPipeConn) LocalAddr() net.Addr         { return memAddr("127.0.0.1:1080") }
func (c *memPipeConn) RemoteAddr() net.Addr        { return memAddr("127.0.0.1:50000") }
func (c *memPipeConn) SetDeadline(time.Time) error { return nil }
func (c *memPipeConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *memPipeConn) SetWriteDeadline(time.Time) error { return nil }

func TestSocks5TCPClientAndServer(t *testing.T) {
	if _, err := NewSocks5("://bad", nil, nil); err == nil {
		t.Fatal("NewSocks5 succeeded with invalid URL")
	}

	dEmpty, err := NewSocks5Dialer("socks5://", &mockDialer{addr: "BASE"})
	if err != nil || dEmpty.Addr() != "BASE" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}

	var targets []string
	var mu sync.Mutex
	pxy := &mockProxy{
		dialer: &mockDialer{addr: "DIRECT"},
		dialFn: func(network, addr string) (net.Conn, error) {
			mu.Lock()
			targets = append(targets, addr)
			mu.Unlock()
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				buf := make([]byte, 4096)
				n, err := s.Read(buf)
				if err == nil && n > 0 {
					_, _ = s.Write(buf[:n])
				}
			}()
			return c, nil
		},
	}

	// No-auth + auth E2E across IPv4, IPv6, and domain targets.
	for _, tc := range []struct {
		name     string
		srvURL   string
		cliURL   string
		target   string
		wantFail bool
	}{
		{"noauth ipv4", "socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080", "1.2.3.4:80", false},
		{"noauth ipv6", "socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080", "[2001:db8::1]:443", false},
		{"auth domain", "socks5://u1:p1@127.0.0.1:1080", "socks5://u1:p1@127.0.0.1:1080", "example.com:8443", false},
		{"auth wrong pass", "socks5://u1:p1@127.0.0.1:1080", "socks5://u1:wrong@127.0.0.1:1080", "example.com:80", true},
		{"auth missing", "socks5://u1:p1@127.0.0.1:1080", "socks5://127.0.0.1:1080", "example.com:80", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := NewSocks5Server(tc.srvURL, pxy)
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			dialer, err := NewSocks5Dialer(tc.cliURL, &mockDialer{
				addr: "PIPE",
				dial: func(network, addr string) (net.Conn, error) {
					c, s := newBufferedPipe()
					wg.Go(func() { srv.Serve(s) })
					return c, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if dialer.Addr() != "127.0.0.1:1080" {
				t.Fatalf("Addr() = %q", dialer.Addr())
			}

			c, err := dialer.Dial("tcp", tc.target)
			if tc.wantFail {
				if err == nil {
					c.Close()
					t.Fatalf("expected Dial failure for %s", tc.name)
				}
				wg.Wait()
				return
			}
			if err != nil {
				t.Fatalf("Dial(%s) error = %v", tc.target, err)
			}
			msg := []byte("socks5-echo-" + tc.name)
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("echo = %q, %v", got, err)
			}
			c.Close()
			wg.Wait()
		})
	}

	// Unsupported network error.
	if _, err := dEmpty.Dial("udp", "1.2.3.4:53"); err == nil {
		t.Fatal("Dial(udp) unexpectedly succeeded")
	}

	// Unsupported command (CmdBind) rejected by server.
	srv, _ := NewSocks5Server("socks5://127.0.0.1:1080", pxy)
	c1, s1 := net.Pipe()
	var wg sync.WaitGroup
	wg.Go(func() { srv.Serve(s1) })
	_, _ = c1.Write([]byte{Version, 1, socks.AuthNone})
	var authReply [2]byte
	_, _ = io.ReadFull(c1, authReply[:])
	_, _ = c1.Write(append([]byte{Version, socks.CmdBind, 0}, socks.ParseAddr("1.2.3.4:80")...))
	_, _ = io.ReadAll(c1)
	c1.Close()
	wg.Wait()

	// Upstream dial error path on server.
	errSrv, _ := NewSocks5Server("socks5://127.0.0.1:1080", &mockProxy{
		dialer: &mockDialer{addr: "ERR"},
		dialFn: func(string, string) (net.Conn, error) { return nil, errors.New("upstream down") },
	})
	dFail, _ := NewSocks5Dialer("socks5://127.0.0.1:1080", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { errSrv.Serve(s) })
			return c, nil
		},
	})
	fc, err := dFail.Dial("tcp", "1.2.3.4:80")
	if err == nil {
		// Server writes SOCKS5 success before dialing upstream, so first Read returns EOF.
		if _, rerr := fc.Read(make([]byte, 1)); rerr == nil {
			t.Fatal("expected EOF on failed upstream")
		}
		fc.Close()
	}
	wg.Wait()
}

type memPacket struct {
	data []byte
	addr net.Addr
}

type memPacketConn struct {
	in     chan memPacket
	out    chan memPacket
	mu     sync.Mutex
	closed bool
}

func newMemPacketConn() *memPacketConn {
	return &memPacketConn{in: make(chan memPacket, 8), out: make(chan memPacket, 8)}
}

func (m *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-m.in
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, pkt.data), pkt.addr, nil
}
func (m *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	m.out <- memPacket{data: append([]byte(nil), p...), addr: addr}
	return len(p), nil
}
func (m *memPacketConn) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.in)
	}
	m.mu.Unlock()
	return nil
}
func (m *memPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
}
func (m *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestSocks5PktConnAndDialUDP(t *testing.T) {
	rawPC := newMemPacketConn()
	ctrlC, ctrlS := net.Pipe()
	defer ctrlS.Close()

	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
	pktConn := NewPktConn(rawPC, relayAddr, socks.ParseAddr("8.8.8.8:53"), ctrlC)
	defer pktConn.Close()

	// WriteTo wraps payload with RSV(2)+FRAG(1)+socks.Addr.
	dstAddr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	n, err := pktConn.WriteTo([]byte("dns-q"), dstAddr)
	if err != nil || n != 5 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	sent := <-rawPC.out
	if !bytes.HasPrefix(sent.data, []byte{0, 0, 0}) || !bytes.HasSuffix(sent.data, []byte("dns-q")) {
		t.Fatalf("unexpected wrapped packet: %x", sent.data)
	}
	if gotAddr := socks.SplitAddr(sent.data[3:]); gotAddr == nil || gotAddr.String() != "1.1.1.1:53" {
		t.Fatalf("unexpected embedded target addr: %v", gotAddr)
	}

	// ReadFrom strips SOCKS5 UDP header and returns target addr.
	respPkt := append([]byte{0, 0, 0}, socks.ParseAddr("1.1.1.1:53")...)
	respPkt = append(respPkt, []byte("dns-a")...)
	rawPC.in <- memPacket{data: respPkt, addr: relayAddr}

	rbuf := make([]byte, 128)
	rn, raddr, err := pktConn.ReadFrom(rbuf)
	if err != nil || string(rbuf[:rn]) != "dns-a" || raddr.String() != "1.1.1.1:53" {
		t.Fatalf("ReadFrom = %q, %v, %v", rbuf[:rn], raddr, err)
	}

	// Short/invalid packet error paths.
	rawPC.in <- memPacket{data: []byte{0, 0}, addr: relayAddr}
	if _, _, err := pktConn.ReadFrom(rbuf); err == nil {
		t.Fatal("expected short packet error")
	}
	rawPC.in <- memPacket{data: []byte{0, 0, 0, 99, 1, 2}, addr: relayAddr}
	if _, _, err := pktConn.ReadFrom(rbuf); err == nil {
		t.Fatal("expected invalid addr error")
	}

	// DialUDP E2E with fake server returning 0.0.0.0:5353 (tests unspecified IP replacement).
	udpRaw := newMemPacketConn()
	var wg sync.WaitGroup
	d, err := NewSocks5Dialer("socks5://127.0.0.1:1080", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() {
				defer s.Close()
				srv, _ := NewSocks5Server("socks5://127.0.0.1:1080", &mockProxy{dialer: &mockDialer{addr: "DIRECT"}})
				srv.Serve(s)
			})
			return c, nil
		},
		udp: func(network, addr string) (net.PacketConn, error) {
			if addr != "127.0.0.1:1" && !bytes.HasPrefix([]byte(addr), []byte("127.0.0.1:")) {
				t.Errorf("DialUDP resolved unexpected relay addr: %q", addr)
			}
			return udpRaw, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	upc, err := d.DialUDP("udp", "9.9.9.9:53")
	if err != nil {
		t.Fatalf("DialUDP error = %v", err)
	}
	if _, err := upc.WriteTo([]byte("hi"), nil); err != nil {
		t.Fatal(err)
	}
	outPkt := <-udpRaw.out
	if !bytes.HasSuffix(outPkt.data, []byte("hi")) {
		t.Fatalf("DialUDP WriteTo payload = %x", outPkt.data)
	}
	upc.Close()
	wg.Wait()
}
