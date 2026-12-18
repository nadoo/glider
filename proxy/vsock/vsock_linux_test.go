//go:build linux

package vsock

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/nadoo/glider/proxy"
	_ "github.com/nadoo/glider/proxy/tcp"
)

type mockDialer struct {
	addr string
}

func (d *mockDialer) Addr() string { return d.addr }
func (d *mockDialer) Dial(string, string) (net.Conn, error) {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		buf := make([]byte, 1024)
		if n, err := s.Read(buf); err == nil && n > 0 {
			_, _ = s.Write(buf[:n])
		}
	}()
	return c, nil
}
func (d *mockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

type mockProxy struct {
	dialer      proxy.Dialer
	dialFn      func(string, string) (net.Conn, error)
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

func TestVSockConstructorsAndServe(t *testing.T) {
	for _, bad := range []string{"://bad", "vsock://badcid:8080", "vsock://3:badport"} {
		if _, err := NewVSock(bad, nil, nil); err == nil {
			t.Fatalf("NewVSock(%q) succeeded, want error", bad)
		}
	}

	d, err := NewVSockDialer("vsock://2:1080", &mockDialer{addr: "UP"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Addr() != "2:1080" {
		t.Fatalf("Addr() = %q, want 2:1080", d.Addr())
	}
	if _, err := d.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	dEmpty, err := NewVSockDialer("vsock://", &mockDialer{addr: "FALLBACK"})
	if err != nil || dEmpty.Addr() != "FALLBACK" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}

	// Addr and sockaddrToVsock helpers.
	a := Addr{CID: 3, Port: 9000}
	if a.Network() != "vsock" || a.String() != "3:9000" {
		t.Fatalf("Addr = (%q, %q)", a.Network(), a.String())
	}
	if got := sockaddrToVsock(&unix.SockaddrVM{CID: 5, Port: 77}); got == nil || got.CID != 5 || got.Port != 77 {
		t.Fatalf("sockaddrToVsock = %+v", got)
	}
	if got := sockaddrToVsock(&unix.SockaddrInet4{}); got != nil {
		t.Fatalf("sockaddrToVsock(inet4) = %+v, want nil", got)
	}

	// NewVSockServer with explicit CID != 0 avoids /dev/vsock ioctl.
	pxy := &mockProxy{dialer: &mockDialer{addr: "ECHO"}}
	for _, sURL := range []string{"vsock://1:8080", "vsock://1:8080,tcp://127.0.0.1:1"} {
		srv, err := NewVSockServer(sURL, pxy)
		if err != nil {
			t.Fatal(err)
		}
		c, s := net.Pipe()
		var wg sync.WaitGroup
		wg.Go(func() { srv.Serve(s) })
		msg := []byte("vsock-echo")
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

	// Dial error calls Record(false).
	errPxy := &mockProxy{
		dialer: &mockDialer{addr: "ERR"},
		dialFn: func(string, string) (net.Conn, error) { return nil, errors.New("dial fail") },
	}
	errSrv, _ := NewVSockServer("vsock://1:8080", errPxy)
	c1, c2 := net.Pipe()
	c1.Close()
	errSrv.Serve(c2)
	if errPxy.recordFalse.Load() != 1 {
		t.Fatalf("Record(false) = %d, want 1", errPxy.recordFalse.Load())
	}
}
