package ss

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
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8388}
}
func (m *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

type mockDialer struct {
	addr string
	dial func(network, addr string) (net.Conn, error)
	udp  func(network, addr string) (net.PacketConn, error)
}

func (d *mockDialer) Addr() string                                { return d.addr }
func (d *mockDialer) Dial(network, addr string) (net.Conn, error) { return d.dial(network, addr) }
func (d *mockDialer) DialUDP(network, addr string) (net.PacketConn, error) {
	if d.udp != nil {
		return d.udp(network, addr)
	}
	return nil, proxy.ErrNotSupported
}

type mockProxy struct {
	dialer      proxy.Dialer
	dialFn      func(network, addr string) (net.Conn, error)
	udpFn       func(network, addr string) (net.PacketConn, error)
	recordFalse atomic.Int32
}

func (p *mockProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	c, err := p.dialFn(network, addr)
	return c, p.dialer, err
}
func (p *mockProxy) DialUDP(network, addr string) (net.PacketConn, proxy.UDPDialer, error) {
	if p.udpFn != nil {
		pc, err := p.udpFn(network, addr)
		return pc, p.dialer, err
	}
	return nil, p.dialer, proxy.ErrNotSupported
}
func (p *mockProxy) NextDialer(string) proxy.Dialer { return p.dialer }
func (p *mockProxy) Record(_ proxy.Dialer, success bool) {
	if !success {
		p.recordFalse.Add(1)
	}
}

func TestSSTCPAndAntiProbe(t *testing.T) {
	if _, err := NewSS("://bad", nil, nil); err == nil {
		t.Fatal("NewSS succeeded with invalid URL")
	}

	dEmpty, err := NewSSDialer("ss://none:@", &mockDialer{addr: "FALLBACK"})
	if err != nil || dEmpty.Addr() != "FALLBACK" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.Dial("tcp", "invalid-target"); err == nil {
		t.Fatal("Dial succeeded with invalid target address")
	}

	for _, method := range []string{"AEAD_AES_256_GCM:secret", "AEAD_CHACHA20_POLY1305:secret", "AES-128-CTR:secret", "none:"} {
		t.Run(method, func(t *testing.T) {
			urlStr := "ss://" + method + "@127.0.0.1:8388"
			var dialedTarget string
			pxy := &mockProxy{
				dialer: &mockDialer{
					addr: "DIRECT",
					dial: func(network, addr string) (net.Conn, error) {
						dialedTarget = addr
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
				},
			}
			srv, err := NewSSServer(urlStr, pxy)
			if err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			dialer, err := NewSSDialer(urlStr, &mockDialer{
				addr: "PIPE",
				dial: func(string, string) (net.Conn, error) {
					c, s := net.Pipe()
					wg.Go(func() { srv.Serve(s) })
					return c, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if dialer.Addr() != "127.0.0.1:8388" {
				t.Fatalf("Addr() = %q", dialer.Addr())
			}

			c, err := dialer.Dial("tcp", "example.com:443")
			if err != nil {
				t.Fatalf("Dial error = %v", err)
			}
			msg := []byte("ss-payload-" + method)
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("echo = %q, %v", got, err)
			}
			c.Close()
			wg.Wait()
			if dialedTarget != "example.com:443" {
				t.Fatalf("dialedTarget = %q, want example.com:443", dialedTarget)
			}
		})
	}

	// Anti-probing drain path on corrupt target address (must close client write side).
	srv, _ := NewSSServer("ss://AEAD_AES_256_GCM:secret@127.0.0.1:8388", &mockProxy{dialer: &mockDialer{addr: "DIRECT"}})
	c, s := net.Pipe()
	var wg sync.WaitGroup
	wg.Go(func() { srv.Serve(s) })
	_, _ = c.Write([]byte("corrupt-probe-bytes"))
	c.Close()
	wg.Wait()
}

func TestSSPktConnDialUDPAndServeSession(t *testing.T) {
	rawCli := newMemPacketConn()
	rawSrv := newMemPacketConn()
	defer rawCli.Close()
	defer rawSrv.Close()

	urlStr := "ss://AEAD_AES_256_GCM:secret@127.0.0.1:8388"
	dialer, err := NewSSDialer(urlStr, &mockDialer{
		addr: "PIPE",
		udp:  func(string, string) (net.PacketConn, error) { return rawCli, nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	pc, err := dialer.DialUDP("udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	srvInst, err := NewSSServer(urlStr, &mockProxy{dialer: &mockDialer{addr: "DIRECT"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := srvInst.(*SS)

	// Send via client DialUDP (encrypted) -> decrypt via server PacketConn + PktConn.
	if _, err := pc.WriteTo([]byte("udp-query"), nil); err != nil {
		t.Fatal(err)
	}
	rawSrv.in <- <-rawCli.out

	srvPktConn := NewPktConn(srv.PacketConn(rawSrv), nil, nil)
	buf := make([]byte, 256)
	n, target, err := srvPktConn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp-query" || target.String() != "1.1.1.1:53" {
		t.Fatalf("srvPktConn.ReadFrom = %q, %v, %v", buf[:n], target, err)
	}

	// Reply back via srvPktConn -> read via client PktConn.
	if _, err := srvPktConn.WriteTo([]byte("udp-answer"), target); err != nil {
		t.Fatal(err)
	}
	rawCli.in <- <-rawSrv.out
	n, gotTarget, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp-answer" || gotTarget.String() != "1.1.1.1:53" {
		t.Fatalf("client ReadFrom = %q, %v, %v", buf[:n], gotTarget, err)
	}

	// White-box serveSession test with cleanup of nm.
	dstPC := newMemPacketConn()
	srcPC := NewPktConn(newMemPacketConn(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}, socks.ParseAddr("8.8.8.8:53"))
	srv.proxy = &mockProxy{
		dialer: &mockDialer{addr: "DST"},
		udpFn:  func(string, string) (net.PacketConn, error) { return dstPC, nil },
	}
	srcAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	dstAddr := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	sessKey := srcAddr.String()
	sess := newSession(sessKey, srcAddr, dstAddr, srcPC)
	nm.Store(sessKey, sess)
	t.Cleanup(func() { nm.Delete(sessKey) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveSession(sess)
	}()
	sess.msgCh <- message{dst: dstAddr, msg: []byte("session-msg")}
	outPkt := <-dstPC.out
	if string(outPkt.data) != "session-msg" || outPkt.addr.String() != "8.8.8.8:53" {
		t.Fatalf("serveSession forwarded (%q, %v)", outPkt.data, outPkt.addr)
	}
	dstPC.Close()
	<-done

	// Invalid WriteTo address fails cleanly.
	if _, err := (&PktConn{PacketConn: rawCli}).WriteTo([]byte("x"), nil); err == nil {
		t.Fatal("WriteTo succeeded with nil target")
	}
	if _, err := NewSSDialer("ss://none:@bad-udp", &mockDialer{
		addr: "PIPE",
		udp:  func(string, string) (net.PacketConn, error) { return rawCli, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&SS{dialer: &mockDialer{addr: "UP", udp: func(string, string) (net.PacketConn, error) { return rawCli, nil }}, addr: "bad-no-port", Cipher: srv.Cipher}).DialUDP("udp", "1.1.1.1:53"); err == nil {
		t.Fatal("expected ResolveUDPAddr error")
	}
	_ = errors.New("")
}
