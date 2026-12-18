package smux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/nadoo/glider/proxy"
	_ "github.com/nadoo/glider/proxy/tcp"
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
	dialFn      func(network, addr string) (net.Conn, error)
	recordFalse atomic.Int32
}

func (p *mockProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	if p.dialFn != nil {
		c, err := p.dialFn(network, addr)
		return c, p.dialer, err
	}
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

func TestSmuxClientAndServer(t *testing.T) {
	if _, err := NewSmuxDialer("://bad", nil); err == nil {
		t.Fatal("NewSmuxDialer succeeded with bad URL")
	}
	if _, err := NewSmuxServer("://bad", nil); err == nil {
		t.Fatal("NewSmuxServer succeeded with bad URL")
	}
	if _, err := NewSmuxServer("smux://:8080,unknown_xyz://", &mockProxy{}); err == nil {
		t.Fatal("NewSmuxServer succeeded with unknown chained server")
	}

	dEmpty, err := NewSmuxDialer("smux://", &mockDialer{addr: "UP"})
	if err != nil || dEmpty.Addr() != "UP" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	pxy := &mockProxy{
		dialer: &mockDialer{
			addr: "ECHO",
			dial: func(string, string) (net.Conn, error) {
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

	srv, err := NewSmuxServer("smux://127.0.0.1:8000", pxy)
	if err != nil {
		t.Fatal(err)
	}

	var dialCount atomic.Int32
	var mu sync.Mutex
	var conns []net.Conn
	closeUnderlying := func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		mu.Unlock()
	}
	t.Cleanup(closeUnderlying)

	var srvWG sync.WaitGroup
	dialer, err := NewSmuxDialer("smux://127.0.0.1:8000", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			dialCount.Add(1)
			c, s := net.Pipe()
			mu.Lock()
			conns = append(conns, c, s)
			mu.Unlock()
			srvWG.Go(func() { srv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Open two streams over the same multiplexed session.
	for _, msg := range []string{"stream-one", "stream-two"} {
		st, err := dialer.Dial("tcp", "ignored:80")
		if err != nil {
			t.Fatalf("Dial error = %v", err)
		}
		if _, err := io.WriteString(st, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, []byte(msg)) {
			t.Fatalf("echo = %q, %v", got, err)
		}
		st.Close()
	}
	if dialCount.Load() != 1 {
		t.Fatalf("underlying dialCount = %d, want 1", dialCount.Load())
	}

	// Close underlying session and verify reconnect on next Dial.
	closeUnderlying()
	srvWG.Wait()

	st3, err := dialer.Dial("tcp", "ignored:80")
	if err != nil {
		t.Fatalf("reconnect Dial error = %v", err)
	}
	if _, err := io.WriteString(st3, "reconnected"); err != nil {
		t.Fatal(err)
	}
	got3 := make([]byte, len("reconnected"))
	if _, err := io.ReadFull(st3, got3); err != nil || string(got3) != "reconnected" {
		t.Fatalf("reconnect echo = %q, %v", got3, err)
	}
	st3.Close()
	closeUnderlying()
	srvWG.Wait()

	// Chained server delegation + dial error path.
	chainedSrv, err := NewSmuxServer("smux://127.0.0.1:8000,tcp://127.0.0.1:1", pxy)
	if err != nil {
		t.Fatal(err)
	}
	cChained, _ := NewSmuxDialer("smux://127.0.0.1:8000", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			mu.Lock()
			conns = append(conns, c, s)
			mu.Unlock()
			srvWG.Go(func() { chainedSrv.Serve(s) })
			return c, nil
		},
	})
	sc, err := cChained.Dial("tcp", "ignored:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(sc, "chain")
	buf := make([]byte, 5)
	if _, err := io.ReadFull(sc, buf); err != nil || string(buf) != "chain" {
		t.Fatalf("chained echo = %q, %v", buf, err)
	}
	sc.Close()
	closeUnderlying()
	srvWG.Wait()
}
