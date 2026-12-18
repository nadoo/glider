package unix

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/nadoo/glider/proxy"
	_ "github.com/nadoo/glider/proxy/tcp"
)

type mockDialer struct{ addr string }

func (d *mockDialer) Addr() string { return d.addr }
func (d *mockDialer) Dial(string, string) (net.Conn, error) {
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
}
func (d *mockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

type mockProxy struct {
	dialFn      func(network, addr string) (net.Conn, error)
	dialer      proxy.Dialer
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

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gu-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestUnixDialerAndServer(t *testing.T) {
	if _, err := NewUnix("://bad", nil, nil); err == nil {
		t.Fatal("NewUnix succeeded with invalid URL")
	}
	if _, err := NewUnixServer("unix:///tmp/a,unknown_scheme_xyz://", &mockProxy{dialer: &mockDialer{"DIRECT"}}); err == nil {
		t.Fatal("NewUnixServer succeeded with unknown chained scheme")
	}

	dEmpty, err := NewUnixDialer("unix://", &mockDialer{addr: "FALLBACK"})
	if err != nil || dEmpty.Addr() != "FALLBACK" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}

	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "s.sock")
	u := "unix://" + sockPath

	pxy := &mockProxy{dialer: &mockDialer{addr: "ECHO"}}
	srv, err := NewUnixServer(u, pxy)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := NewUnixDialer(u, &mockDialer{addr: "DIRECT"})
	if err != nil {
		t.Fatal(err)
	}
	if dialer.Addr() != sockPath {
		t.Fatalf("Addr() = %q, want %q", dialer.Addr(), sockPath)
	}

	// Serve standalone and chained over net.Pipe.
	msg := []byte("unix-stream-echo")
	got := make([]byte, len(msg))
	for _, s := range []proxy.Server{
		srv,
		func() proxy.Server {
			cs, err := NewUnixServer(u+",tcp://127.0.0.1:1", pxy)
			if err != nil {
				t.Fatal(err)
			}
			return cs
		}(),
	} {
		c1, c2 := net.Pipe()
		var wg sync.WaitGroup
		wg.Go(func() { s.Serve(c2) })
		if _, err := c1.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c1, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("Serve echo = %q, %v", got, err)
		}
		c1.Close()
		wg.Wait()
	}

	// Dial error Record(false).
	errPxy := &mockProxy{
		dialer: &mockDialer{addr: "ERR"},
		dialFn: func(string, string) (net.Conn, error) { return nil, errors.New("dial err") },
	}
	errSrv, _ := NewUnixServer(u, errPxy)
	p1, p2 := net.Pipe()
	p1.Close()
	errSrv.Serve(p2)
	if errPxy.recordFalse.Load() != 1 {
		t.Fatalf("Record(false) = %d, want 1", errPxy.recordFalse.Load())
	}

	// Real OS Unix stream & unixgram tests (skipped if sandbox blocks AF_UNIX connect).
	t.Run("os unix sockets", func(t *testing.T) {
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			if strings.Contains(err.Error(), "operation not permitted") {
				t.Skip("sandbox blocks unix socket listen")
			}
			t.Fatal(err)
		}
		defer ln.Close()

		var srvWG sync.WaitGroup
		srvWG.Go(func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.Serve(c)
		})

		c, err := dialer.Dial("unix", "ignored")
		if err != nil {
			if strings.Contains(err.Error(), "operation not permitted") {
				ln.Close()
				srvWG.Wait()
				t.Skip("sandbox blocks unix socket connect")
			}
			t.Fatalf("Dial(unix) error = %v", err)
		}
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("echo = %q, %v", got, err)
		}
		c.Close()
		srvWG.Wait()

		if runtime.GOOS != "windows" {
			srvPC, err := net.ListenPacket("unixgram", sockPath+"u")
			if err != nil {
				t.Fatal(err)
			}
			defer srvPC.Close()

			doneEcho := make(chan struct{})
			go func() {
				defer close(doneEcho)
				buf := make([]byte, 128)
				n, raddr, err := srvPC.ReadFrom(buf)
				if err == nil {
					_, _ = srvPC.WriteTo(buf[:n], raddr)
				}
			}()

			upc, err := dialer.DialUDP("udp", "c1")
			if err != nil {
				t.Fatalf("DialUDP error = %v", err)
			}
			if _, err := upc.WriteTo([]byte("ping-dgram"), nil); err != nil {
				t.Fatal(err)
			}
			rbuf := make([]byte, 64)
			n, addr, err := upc.ReadFrom(rbuf)
			if err != nil || string(rbuf[:n]) != "ping-dgram" || addr == nil {
				t.Fatalf("ReadFrom = %q, %v, %v", rbuf[:n], addr, err)
			}
			upc.Close()
			<-doneEcho
		}
	})
}
