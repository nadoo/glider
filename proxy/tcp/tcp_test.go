package tcp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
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

func TestTCPDialerAndServer(t *testing.T) {
	if _, err := NewTCP("://bad-url", nil, nil); err == nil {
		t.Fatal("NewTCP succeeded with invalid URL")
	}

	dEmpty, err := NewTCPDialer("tcp://", &mockDialer{addr: "UP"})
	if err != nil {
		t.Fatal(err)
	}
	if dEmpty.Addr() != "UP" {
		t.Fatalf("empty addr Dialer.Addr() = %q, want UP", dEmpty.Addr())
	}
	if _, err := dEmpty.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	// Echo backend via mockProxy.
	srvProxy := &mockProxy{
		dialer: &mockDialer{
			addr: "BACKEND",
			dial: func(network, addr string) (net.Conn, error) {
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
	srv, err := NewTCPServer("tcp://127.0.0.1:9000", srvProxy)
	if err != nil {
		t.Fatal(err)
	}

	// Dialer ignores network/addr args and dials s.addr.
	var dialedAddr string
	d, err := NewTCPDialer("tcp://127.0.0.1:9000", &mockDialer{
		addr: "PIPE",
		dial: func(network, addr string) (net.Conn, error) {
			dialedAddr = addr
			c, s := net.Pipe()
			go srv.Serve(s)
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Addr() != "127.0.0.1:9000" {
		t.Fatalf("Addr() = %q, want 127.0.0.1:9000", d.Addr())
	}

	c, err := d.Dial("tcp", "ignored:1234")
	if err != nil {
		t.Fatal(err)
	}
	if dialedAddr != "127.0.0.1:9000" {
		t.Fatalf("dialed %q, want 127.0.0.1:9000", dialedAddr)
	}

	msg := []byte("tcp-tunnel-echo")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, %v", got, err)
	}
	c.Close()

	// Dial error in Serve calls Record(dialer, false).
	errProxy := &mockProxy{
		dialer: &mockDialer{
			addr: "FAIL",
			dial: func(string, string) (net.Conn, error) { return nil, errors.New("dial fail") },
		},
	}
	errSrv, err := NewTCPServer("tcp://:0", errProxy)
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	c1.Close()
	errSrv.Serve(c2)
	if errProxy.recordFalse.Load() != 1 {
		t.Fatalf("Record(false) count = %d, want 1", errProxy.recordFalse.Load())
	}
}
