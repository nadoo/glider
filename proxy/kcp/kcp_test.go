package kcp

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
}

func (d *mockDialer) Addr() string                          { return d.addr }
func (d *mockDialer) Dial(string, string) (net.Conn, error) { return nil, proxy.ErrNotSupported }
func (d *mockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

type mockProxy struct {
	dialer      proxy.Dialer
	dialFn      func(network, addr string) (net.Conn, error)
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

func TestKCPConstructorsAndServe(t *testing.T) {
	for _, bad := range []string{
		"://bad",
		"kcp://aes:secret@127.0.0.1:4000?dataShards=abc",
		"kcp://aes:secret@127.0.0.1:4000?parityShards=xyz",
		"kcp://unknown:secret@127.0.0.1:4000",
	} {
		if _, err := NewKCP(bad, nil, nil); err == nil {
			t.Fatalf("NewKCP(%q) succeeded, want error", bad)
		}
	}
	if _, err := NewKCPServer("kcp://:4000,unknown_xyz://", &mockProxy{}); err == nil {
		t.Fatal("NewKCPServer succeeded with unknown chained server")
	}

	// All supported crypt algorithms.
	for _, crypt := range []string{"", "none", "sm4", "tea", "xor", "aes", "aes-128", "aes-192", "blowfish", "twofish", "cast5", "3des", "xtea", "salsa20"} {
		u := "kcp://127.0.0.1:4000"
		if crypt != "" {
			u = "kcp://" + crypt + ":pass@127.0.0.1:4000?dataShards=0&parityShards=0&mode=fast2"
		}
		d, err := NewKCPDialer(u, &mockDialer{addr: "UP"})
		if err != nil {
			t.Fatalf("NewKCPDialer(%q) error = %v", u, err)
		}
		if d.Addr() != "127.0.0.1:4000" {
			t.Fatalf("Addr() = %q", d.Addr())
		}
	}

	dEmpty, err := NewKCPDialer("kcp://", &mockDialer{addr: "FALLBACK"})
	if err != nil || dEmpty.Addr() != "FALLBACK" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	// Serve standalone and chained over net.Pipe.
	pxy := &mockProxy{
		dialer: &mockDialer{addr: "ECHO"},
		dialFn: func(string, string) (net.Conn, error) {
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

	for _, urlStr := range []string{"kcp://aes:secret@127.0.0.1:4000", "kcp://aes:secret@127.0.0.1:4000,tcp://127.0.0.1:1"} {
		srv, err := NewKCPServer(urlStr, pxy)
		if err != nil {
			t.Fatal(err)
		}
		c, s := net.Pipe()
		var wg sync.WaitGroup
		wg.Go(func() { srv.Serve(s) })

		msg := []byte("kcp-serve-echo")
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("echo = %q, %v", got, err)
		}
		c.Close()
		wg.Wait()
	}

	// Serve dial error invokes Record(false).
	errPxy := &mockProxy{
		dialer: &mockDialer{addr: "ERR"},
		dialFn: func(string, string) (net.Conn, error) { return nil, errors.New("dial err") },
	}
	errSrv, _ := NewKCPServer("kcp://:4000", errPxy)
	c1, c2 := net.Pipe()
	c1.Close()
	errSrv.Serve(c2)
	if errPxy.recordFalse.Load() != 1 {
		t.Fatalf("Record(false) = %d, want 1", errPxy.recordFalse.Load())
	}
}
