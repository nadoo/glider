package mixed

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/proxy/http"
	"github.com/nadoo/glider/proxy/socks5"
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
	dialer proxy.Dialer
	dialFn func(network, addr string) (net.Conn, error)
}

func (p *mockProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	c, err := p.dialFn(network, addr)
	return c, p.dialer, err
}
func (p *mockProxy) DialUDP(string, string) (net.PacketConn, proxy.UDPDialer, error) {
	return nil, p.dialer, proxy.ErrNotSupported
}
func (p *mockProxy) NextDialer(string) proxy.Dialer { return p.dialer }
func (p *mockProxy) Record(proxy.Dialer, bool)      {}

func TestMixedServeHTTPAndSocks5(t *testing.T) {
	if _, err := NewMixed("://bad", nil); err == nil {
		t.Fatal("NewMixed succeeded with invalid URL")
	}

	pxy := &mockProxy{
		dialer: &mockDialer{addr: "DIRECT"},
		dialFn: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				if addr == "web.local:80" {
					r := bufio.NewReader(s)
					line, _ := r.ReadString('\n')
					for {
						l, err := r.ReadString('\n')
						if err != nil || l == "\r\n" {
							break
						}
					}
					_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"+line[:3])
					return
				}
				buf := make([]byte, 4096)
				n, err := s.Read(buf)
				if err == nil && n > 0 {
					_, _ = s.Write(buf[:n])
				}
			}()
			return c, nil
		},
	}

	srv, err := NewMixedServer("mixed://u1:p1@127.0.0.1:8443", pxy)
	if err != nil {
		t.Fatal(err)
	}

	// 1. SOCKS5 client through Mixed server.
	var wg sync.WaitGroup
	s5Dialer, err := socks5.NewSocks5Dialer("socks5://u1:p1@127.0.0.1:8443", &mockDialer{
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
	c5, err := s5Dialer.Dial("tcp", "echo.local:443")
	if err != nil {
		t.Fatalf("SOCKS5 via mixed Dial error = %v", err)
	}
	_, _ = io.WriteString(c5, "s5-ok")
	b5 := make([]byte, 5)
	if _, err := io.ReadFull(c5, b5); err != nil || !bytes.Equal(b5, []byte("s5-ok")) {
		t.Fatalf("SOCKS5 via mixed echo = %q, %v", b5, err)
	}
	c5.Close()
	wg.Wait()

	// 2. HTTP CONNECT client through Mixed server.
	httpDialer, err := http.NewHTTPDialer("http://u1:p1@127.0.0.1:8443", &mockDialer{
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
	ch, err := httpDialer.Dial("tcp", "echo.local:443")
	if err != nil {
		t.Fatalf("HTTP CONNECT via mixed Dial error = %v", err)
	}
	_, _ = io.WriteString(ch, "http-ok")
	bh := make([]byte, 7)
	if _, err := io.ReadFull(ch, bh); err != nil || string(bh) != "http-ok" {
		t.Fatalf("HTTP CONNECT via mixed echo = %q, %v", bh, err)
	}
	ch.Close()
	wg.Wait()

	// 3. Plain HTTP GET without auth on unauthenticated mixed server.
	plainSrv, _ := NewMixedServer("mixed://127.0.0.1:8443", pxy)
	c1, s1 := net.Pipe()
	wg.Go(func() { plainSrv.Serve(s1) })
	_, _ = io.WriteString(c1, "GET http://web.local/ HTTP/1.1\r\nHost: web.local\r\n\r\n")
	resp, _ := io.ReadAll(c1)
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("plain HTTP GET via mixed = %q", resp)
	}
	c1.Close()
	wg.Wait()

	// 4. Immediate EOF closes cleanly.
	c2, s2 := net.Pipe()
	c2.Close()
	plainSrv.Serve(s2)
}
