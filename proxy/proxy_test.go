package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type dummyDialer struct {
	addr string
}

func (d *dummyDialer) Addr() string { return d.addr }
func (d *dummyDialer) Dial(network, addr string) (net.Conn, error) {
	return nil, ErrNotSupported
}
func (d *dummyDialer) DialUDP(network, addr string) (net.PacketConn, error) {
	return nil, ErrNotSupported
}

type dummyServer struct{}

func (s *dummyServer) ListenAndServe() {}
func (s *dummyServer) Serve(net.Conn)  {}

type dummyProxy struct{}

func (p *dummyProxy) Dial(network, addr string) (net.Conn, Dialer, error) {
	return nil, &dummyDialer{addr: "DIRECT"}, ErrNotSupported
}
func (p *dummyProxy) DialUDP(network, addr string) (net.PacketConn, UDPDialer, error) {
	return nil, &dummyDialer{addr: "DIRECT"}, ErrNotSupported
}
func (p *dummyProxy) NextDialer(dstAddr string) Dialer { return &dummyDialer{addr: "DIRECT"} }
func (p *dummyProxy) Record(dialer Dialer, success bool) {
}

func TestUsageAndRegistries(t *testing.T) {
	const customUsage = "testproxy_usage"
	AddUsage(customUsage, "custom usage text")
	if got := Usage(customUsage); got != "custom usage text" {
		t.Fatalf("Usage(%q) = %q", customUsage, got)
	}
	if got := Usage("all"); !strings.Contains(got, "custom usage text") || !strings.Contains(got, "Direct scheme") {
		t.Fatalf("Usage(all) missing expected content")
	}
	if got := Usage("no_such_scheme_xyz"); !strings.HasPrefix(got, "can not find usage for:") {
		t.Fatalf("Usage(unknown) = %q", got)
	}

	// Dialer registry.
	baseDialer := &dummyDialer{addr: "DIRECT"}
	if _, err := DialerFromURL("direct://", nil); err == nil {
		t.Fatal("DialerFromURL with nil dialer succeeded")
	}
	if _, err := DialerFromURL("unknown_scheme_xyz://1.2.3.4:1", baseDialer); err == nil {
		t.Fatal("DialerFromURL with unknown scheme succeeded")
	}

	const testScheme = "testdialer_unit"
	t.Cleanup(func() { delete(dialerCreators, testScheme) })
	RegisterDialer("TestDialer_Unit", func(s string, d Dialer) (Dialer, error) {
		return &dummyDialer{addr: s}, nil
	})
	d, err := DialerFromURL(testScheme, baseDialer)
	if err != nil {
		t.Fatalf("DialerFromURL error = %v", err)
	}
	if d.Addr() != testScheme+"://" {
		t.Fatalf("Addr() = %q, want %q", d.Addr(), testScheme+"://")
	}
	if !strings.Contains(DialerSchemes(), testScheme) {
		t.Fatalf("DialerSchemes() = %q missing %q", DialerSchemes(), testScheme)
	}

	dDirect, err := DialerFromURL("DIRECT://", baseDialer)
	if err != nil || dDirect != baseDialer {
		t.Fatalf("DialerFromURL(DIRECT) = %v, %v", dDirect, err)
	}

	// Server registry.
	if _, err := ServerFromURL(":8080", nil); err == nil {
		t.Fatal("ServerFromURL with nil proxy succeeded")
	}
	if _, err := ServerFromURL("unknown_srv_xyz://:8080", &dummyProxy{}); err == nil {
		t.Fatal("ServerFromURL with unknown scheme succeeded")
	}

	const testSrv = "testserver_unit"
	t.Cleanup(func() { delete(serverCreators, testSrv) })
	RegisterServer("TestServer_Unit", func(s string, p Proxy) (Server, error) {
		return &dummyServer{}, nil
	})
	if _, err := ServerFromURL("TESTSERVER_UNIT://:1080", &dummyProxy{}); err != nil {
		t.Fatalf("ServerFromURL error = %v", err)
	}
	if !strings.Contains(ServerSchemes(), testSrv) {
		t.Fatalf("ServerSchemes() = %q missing %q", ServerSchemes(), testSrv)
	}
	// Bare address without "://" defaults to "mixed://".
	if _, err := ServerFromURL(":1080", &dummyProxy{}); err == nil {
		// mixed is not registered in package proxy tests unless imported; expect unknown scheme 'mixed'
	} else if !strings.Contains(err.Error(), "mixed") {
		t.Fatalf("expected default mixed scheme error, got %v", err)
	}
}

func TestDirect(t *testing.T) {
	if _, err := NewDirect("nonexistent_iface_xyz_999", time.Second, 0); err == nil {
		t.Fatal("NewDirect succeeded with nonexistent interface")
	}

	dIP, err := NewDirect("127.0.0.1", time.Second, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("NewDirect(127.0.0.1) error = %v", err)
	}
	if dIP.Addr() != "DIRECT" {
		t.Fatalf("Addr() = %q, want DIRECT", dIP.Addr())
	}
	if pc, err := dIP.DialUDP("udp", "127.0.0.1:9999"); err != nil {
		t.Fatalf("DialUDP error = %v", err)
	} else {
		pc.Close()
	}

	dDefault, err := NewDirectDialer("direct://", nil)
	if err != nil || dDefault.Addr() != "DIRECT" {
		t.Fatalf("NewDirectDialer(nil) = %v, %v", dDefault, err)
	}

	// Verify IFaceIPs on loopback interface when present.
	if ifaces, err := net.Interfaces(); err == nil {
		for i := range ifaces {
			if ifaces[i].Flags&net.FlagLoopback != 0 {
				dIface, err := NewDirect(ifaces[i].Name, 100*time.Millisecond, 0)
				if err != nil {
					t.Fatalf("NewDirect(loopback) error = %v", err)
				}
				_ = dIface.IFaceIPs()
				break
			}
		}
	}

	// Dial invalid address fails cleanly.
	if _, err := dIP.Dial("tcp", "invalid-address-no-port"); err == nil {
		t.Fatal("Dial succeeded with invalid address")
	}
}

func TestConnAndCopyHelpers(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wrapped := NewConn(c1)
	if NewConn(wrapped) != wrapped {
		t.Fatal("NewConn was not idempotent")
	}
	if wrapped.Reader() == nil {
		t.Fatal("Reader() returned nil")
	}

	go func() {
		_, _ = c2.Write([]byte("abcdef"))
		c2.Close()
	}()

	peeked, err := wrapped.Peek(3)
	if err != nil || string(peeked) != "abc" {
		t.Fatalf("Peek(3) = %q, %v", peeked, err)
	}

	var buf [2]byte
	n, err := wrapped.Read(buf[:])
	if err != nil || n != 2 || string(buf[:]) != "ab" {
		t.Fatalf("Read = %d, %q, %v", n, buf[:n], err)
	}

	var out bytes.Buffer
	written, err := wrapped.WriteTo(&out)
	if err != nil || written != 4 || out.String() != "cdef" {
		t.Fatalf("WriteTo = %d, %q, %v", written, out.String(), err)
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}

	// CopyN exact & short EOF.
	out.Reset()
	n64, err := CopyN(&out, strings.NewReader("123456"), 4)
	if err != nil || n64 != 4 || out.String() != "1234" {
		t.Fatalf("CopyN exact = %d, %q, %v", n64, out.String(), err)
	}
	out.Reset()
	n64, err = CopyN(&out, strings.NewReader("12"), 5)
	if !errors.Is(err, io.EOF) || n64 != 2 {
		t.Fatalf("CopyN short = %d, %v, want 2, EOF", n64, err)
	}

	// CopyBuffer error cases.
	if _, err := CopyBuffer(io.Discard, errReader{errors.New("read boom")}); err == nil {
		t.Fatal("CopyBuffer ignored read error")
	}
	if _, err := CopyBuffer(errWriter{errors.New("write boom")}, strings.NewReader("hello")); err == nil {
		t.Fatal("CopyBuffer ignored write error")
	}
	if _, err := CopyBuffer(shortWriter{}, strings.NewReader("hello")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("CopyBuffer short write = %v, want ErrShortWrite", err)
	}
}

func TestRelay(t *testing.T) {
	msg := []byte("relay-bidirectional-payload")

	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	relayDone := make(chan error, 1)
	go func() {
		relayDone <- Relay(a2, b1)
	}()
	go func() {
		defer b2.Close()
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(b2, buf); err == nil {
			_, _ = b2.Write(buf)
		}
	}()

	if _, err := a1.Write(msg); err != nil {
		t.Fatal(err)
	}
	gotBuf := make([]byte, len(msg))
	if _, err := io.ReadFull(a1, gotBuf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBuf, msg) {
		t.Fatalf("relayed = %q, want %q", gotBuf, msg)
	}
	// Close outer ends so Relay observes clean EOF on both sides.
	a1.Close()
	if err := <-relayDone; err != nil {
		t.Fatalf("Relay returned error: %v", err)
	}
	a2.Close()
	b1.Close()
}

type fakePacket struct {
	data []byte
	addr net.Addr
}

type memPacketConn struct {
	in       chan fakePacket
	out      chan fakePacket
	deadline time.Time
	mu       sync.Mutex
	closed   bool
}

func newMemPacketConn() *memPacketConn {
	return &memPacketConn{
		in:  make(chan fakePacket, 8),
		out: make(chan fakePacket, 8),
	}
}

func (m *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	m.mu.Lock()
	dl := m.deadline
	m.mu.Unlock()

	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt, ok := <-m.in:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-timeout:
		return 0, nil, errDeadline
	}
}

func (m *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), p...)
	m.out <- fakePacket{data: cp, addr: addr}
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
func (m *memPacketConn) SetDeadline(t time.Time) error    { return m.SetReadDeadline(t) }
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (m *memPacketConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.deadline = t
	m.mu.Unlock()
	return nil
}

var errDeadline = &timeoutNetErr{}

type timeoutNetErr struct{}

func (e *timeoutNetErr) Error() string   { return "i/o timeout" }
func (e *timeoutNetErr) Timeout() bool   { return true }
func (e *timeoutNetErr) Temporary() bool { return true }

func TestCopyUDP(t *testing.T) {
	src := newMemPacketConn()
	dst := newMemPacketConn()
	defer src.Close()
	defer dst.Close()

	peerAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 5353}
	overrideAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 9000}

	src.in <- fakePacket{data: []byte("pkt1"), addr: peerAddr}
	err := CopyUDP(dst, overrideAddr, src, 30*time.Millisecond, 10*time.Millisecond)
	if err == nil {
		t.Fatal("CopyUDP returned nil, expected timeout error")
	}
	pkt := <-dst.out
	if string(pkt.data) != "pkt1" || pkt.addr != overrideAddr {
		t.Fatalf("CopyUDP forwarded (%q, %v), want (pkt1, %v)", pkt.data, pkt.addr, overrideAddr)
	}

	// writeTo == nil preserves source address.
	src.in <- fakePacket{data: []byte("pkt2"), addr: peerAddr}
	_ = CopyUDP(dst, nil, src, 30*time.Millisecond, 0)
	pkt2 := <-dst.out
	if string(pkt2.data) != "pkt2" || pkt2.addr != peerAddr {
		t.Fatalf("CopyUDP nil writeTo forwarded (%q, %v), want (pkt2, %v)", pkt2.data, pkt2.addr, peerAddr)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) > 1 {
		return len(p) - 1, nil
	}
	return 0, nil
}
