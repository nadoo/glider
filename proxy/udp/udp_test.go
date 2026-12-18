package udp

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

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
	dl     time.Time
}

func newMemPacketConn() *memPacketConn {
	return &memPacketConn{in: make(chan memPacket, 8), out: make(chan memPacket, 8)}
}

func (m *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	m.mu.Lock()
	dl := m.dl
	m.mu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timer = t.C
	}
	select {
	case pkt, ok := <-m.in:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		return copy(p, pkt.data), pkt.addr, nil
	case <-timer:
		return 0, nil, timeoutErr{}
	}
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
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (m *memPacketConn) SetDeadline(t time.Time) error { return m.SetReadDeadline(t) }
func (m *memPacketConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.dl = t
	m.mu.Unlock()
	return nil
}
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type mockDialer struct {
	addr string
	udp  func(network, addr string) (net.PacketConn, error)
}

func (d *mockDialer) Addr() string                          { return d.addr }
func (d *mockDialer) Dial(string, string) (net.Conn, error) { return nil, proxy.ErrNotSupported }
func (d *mockDialer) DialUDP(network, addr string) (net.PacketConn, error) {
	return d.udp(network, addr)
}

type mockProxy struct {
	d *mockDialer
}

func (p *mockProxy) Dial(string, string) (net.Conn, proxy.Dialer, error) {
	return nil, p.d, proxy.ErrNotSupported
}
func (p *mockProxy) DialUDP(network, addr string) (net.PacketConn, proxy.UDPDialer, error) {
	pc, err := p.d.DialUDP(network, addr)
	return pc, p.d, err
}
func (p *mockProxy) NextDialer(string) proxy.Dialer { return p.d }
func (p *mockProxy) Record(proxy.Dialer, bool)      {}

func TestUDPDialerAndServeSession(t *testing.T) {
	if _, err := NewUDP("://bad", nil, nil); err == nil {
		t.Fatal("NewUDP succeeded with bad URL")
	}
	if _, err := NewUDP("udp://invalid-port:abc", nil, nil); err == nil {
		t.Fatal("NewUDP succeeded with invalid port")
	}

	dEmpty, err := NewUDPDialer("udp://", &mockDialer{addr: "UP"})
	if err != nil || dEmpty.Addr() != "UP" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.Dial("tcp", "1.2.3.4:80"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("Dial = %v, want ErrNotSupported", err)
	}

	underlying := newMemPacketConn()
	defer underlying.Close()
	d, err := NewUDPDialer("udp://127.0.0.1:5353", &mockDialer{
		addr: "UP",
		udp:  func(string, string) (net.PacketConn, error) { return underlying, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Addr() != "127.0.0.1:5353" {
		t.Fatalf("Addr() = %q", d.Addr())
	}
	pc, err := d.DialUDP("udp", "9.9.9.9:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	// WriteTo ignores passed addr and forces s.uaddr.
	otherAddr := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	if _, err := pc.WriteTo([]byte("hello"), otherAddr); err != nil {
		t.Fatal(err)
	}
	pkt := <-underlying.out
	if string(pkt.data) != "hello" || pkt.addr.String() != "127.0.0.1:5353" {
		t.Fatalf("WriteTo sent (%q, %v), want (hello, 127.0.0.1:5353)", pkt.data, pkt.addr)
	}

	// Server.Serve is a safe no-op.
	srvIface, err := NewUDPServer("udp://127.0.0.1:0", &mockProxy{d: &mockDialer{addr: "DIRECT"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := srvIface.(*UDP)
	c1, c2 := net.Pipe()
	c1.Close()
	c2.Close()
	srv.Serve(c1)

	// serveSession forward + reverse + clean teardown.
	srcPC := newMemPacketConn()
	dstPC := newMemPacketConn()
	defer srcPC.Close()

	srv.proxy = &mockProxy{d: &mockDialer{
		addr: "DST",
		udp:  func(string, string) (net.PacketConn, error) { return dstPC, nil },
	}}

	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 44444}
	sessKey := clientAddr.String()
	sess := newSession(sessKey, clientAddr, srcPC)
	nm.Store(sessKey, sess)
	t.Cleanup(func() { nm.Delete(sessKey) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveSession(sess)
	}()

	sess.msgCh <- []byte("req")
	forwarded := <-dstPC.out
	if string(forwarded.data) != "req" || forwarded.addr != nil {
		t.Fatalf("serveSession forwarded (%q, %v), want (req, nil)", forwarded.data, forwarded.addr)
	}

	dstPC.in <- memPacket{data: []byte("resp"), addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}}
	reply := <-srcPC.out
	if string(reply.data) != "resp" || reply.addr.String() != clientAddr.String() {
		t.Fatalf("serveSession reply = (%q, %v)", reply.data, reply.addr)
	}

	dstPC.Close()
	<-done
}
