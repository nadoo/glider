package pxyproto

import (
	"io"
	"net"
	"sync"
	"testing"

	"github.com/nadoo/glider/proxy"
)

type captureServer struct {
	mu      sync.Mutex
	remotes []string
	locals  []string
	calls   int
}

func (s *captureServer) ListenAndServe() {}
func (s *captureServer) Serve(c net.Conn) {
	defer c.Close()
	s.mu.Lock()
	s.calls++
	s.remotes = append(s.remotes, c.RemoteAddr().String())
	s.locals = append(s.locals, c.LocalAddr().String())
	s.mu.Unlock()
	_, _ = io.Copy(c, c)
}

type dummyProxy struct{}

func (dummyProxy) Dial(string, string) (net.Conn, proxy.Dialer, error) {
	return nil, nil, proxy.ErrNotSupported
}
func (dummyProxy) DialUDP(string, string) (net.PacketConn, proxy.UDPDialer, error) {
	return nil, nil, proxy.ErrNotSupported
}
func (dummyProxy) NextDialer(string) proxy.Dialer { return nil }
func (dummyProxy) Record(proxy.Dialer, bool)      {}

func TestPxyProtoServer(t *testing.T) {
	if _, err := NewPxyProtoServer("pxyproto://://bad", dummyProxy{}); err == nil {
		t.Fatal("NewPxyProtoServer succeeded with bad URL")
	}
	if _, err := NewPxyProtoServer("pxyproto://:1234", dummyProxy{}); err == nil {
		t.Fatal("NewPxyProtoServer succeeded without chained server")
	}
	if _, err := NewPxyProtoServer("pxyproto://:1234,unknown_inner_xyz://", dummyProxy{}); err == nil {
		t.Fatal("NewPxyProtoServer succeeded with unknown chained server")
	}

	inner := &captureServer{}
	const innerScheme = "pxyproto_test_inner"
	proxy.RegisterServer(innerScheme, func(string, proxy.Proxy) (proxy.Server, error) {
		return inner, nil
	})

	srv, err := NewPxyProtoServer("pxyproto://:1234,"+innerScheme+"://", dummyProxy{})
	if err != nil {
		t.Fatalf("NewPxyProtoServer error = %v", err)
	}

	// Valid IPv4 and IPv6 PROXY v1 headers.
	for _, tc := range []struct {
		name       string
		header     string
		wantRemote string
		wantLocal  string
	}{
		{"TCP4", "PROXY TCP4 192.0.2.1 198.51.100.2 12345 443\r\n", "192.0.2.1:12345", "198.51.100.2:443"},
		{"TCP6", "PROXY TCP6 2001:db8::1 2001:db8::2 54321 8443\r\n", "[2001:db8::1]:54321", "[2001:db8::2]:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := net.Pipe()
			var wg sync.WaitGroup
			wg.Go(func() { srv.Serve(s) })

			if _, err := io.WriteString(c, tc.header+"payload"); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len("payload"))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "payload" {
				t.Fatalf("echo = %q, %v", got, err)
			}
			c.Close()
			wg.Wait()

			inner.mu.Lock()
			lastRem := inner.remotes[len(inner.remotes)-1]
			lastLoc := inner.locals[len(inner.locals)-1]
			inner.mu.Unlock()
			if lastRem != tc.wantRemote || lastLoc != tc.wantLocal {
				t.Fatalf("RemoteAddr=%q LocalAddr=%q, want %q %q", lastRem, lastLoc, tc.wantRemote, tc.wantLocal)
			}
		})
	}

	// Invalid headers must be rejected without invoking inner server.
	callsBefore := inner.calls
	for _, bad := range []string{
		"",
		"GET / HTTP/1.1\r\n",
		"NOTPROXY TCP4 1.2.3.4 5.6.7.8 10 20\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 10\r\n",
		"PROXY TCP4 badip 5.6.7.8 10 20\r\n",
		"PROXY TCP4 1.2.3.4 badip 10 20\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 10 20\n", // missing \r
	} {
		c, s := net.Pipe()
		var wg sync.WaitGroup
		wg.Go(func() { srv.Serve(s) })
		_, _ = io.WriteString(c, bad)
		c.Close()
		wg.Wait()
	}
	if inner.calls != callsBefore {
		t.Fatalf("inner server was called %d times on invalid headers", inner.calls-callsBefore)
	}
}
