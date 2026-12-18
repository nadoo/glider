package http

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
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
	dialFn      func(network, addr string) (net.Conn, error)
	dialer      proxy.Dialer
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

func TestParseRequestAndHelpers(t *testing.T) {
	req, err := parseRequest(bufio.NewReader(strings.NewReader(
		"GET http://example.com/hello?a=1 HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" +
			"Proxy-Connection: keep-alive\r\n\r\n",
	)))
	if err != nil {
		t.Fatalf("parseRequest(GET) error = %v", err)
	}
	if req.target != "example.com:80" || req.ruri != "/hello?a=1" || req.auth == "" {
		t.Fatalf("unexpected GET request: %+v", req)
	}
	if got := req.header.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("Proxy-Authorization was not cleaned: %q", got)
	}
	if got := req.header.Get("Connection"); got != "close" {
		t.Fatalf("Connection = %q, want close", got)
	}

	var buf, absBuf bytes.Buffer
	req.WriteBuf(&buf)
	req.WriteAbsBuf(&absBuf)
	if !strings.HasPrefix(buf.String(), "GET /hello?a=1 HTTP/1.1\r\n") {
		t.Fatalf("WriteBuf = %q", buf.String())
	}
	if !strings.HasPrefix(absBuf.String(), "GET http://example.com/hello?a=1 HTTP/1.1\r\n") {
		t.Fatalf("WriteAbsBuf = %q", absBuf.String())
	}

	reqConn, err := parseRequest(bufio.NewReader(strings.NewReader("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")))
	if err != nil || reqConn.target != "example.com:443" || reqConn.uri != "example.com:443" {
		t.Fatalf("parseRequest(CONNECT) = %+v, %v", reqConn, err)
	}

	if _, err := parseRequest(bufio.NewReader(strings.NewReader("BADLINE\r\n\r\n"))); err == nil {
		t.Fatal("parseRequest succeeded on bad start line")
	}

	if u, p, ok := extractUserPass("Basic dXNlcjpwYXNz"); !ok || u != "user" || p != "pass" {
		t.Fatalf("extractUserPass = (%q, %q, %v)", u, p, ok)
	}
	if _, _, ok := extractUserPass("Bearer xyz"); ok {
		t.Fatal("extractUserPass accepted non-Basic scheme")
	}

	// Ensure writeHeaders sets valid MIME header format.
	var hdrBuf bytes.Buffer
	writeHeaders(&hdrBuf, textproto.MIMEHeader{"X-Test": {"1"}})
	if hdrBuf.String() != "X-Test: 1\r\n\r\n" {
		t.Fatalf("writeHeaders = %q", hdrBuf.String())
	}
}

func TestHTTPClientAndServer(t *testing.T) {
	if _, err := NewHTTP("://bad", nil, nil); err == nil {
		t.Fatal("NewHTTP succeeded with invalid URL")
	}

	dEmpty, err := NewHTTPDialer("http://", &mockDialer{addr: "BASE"})
	if err != nil || dEmpty.Addr() != "BASE" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	var dialedTarget string
	pxy := &mockProxy{
		dialer: &mockDialer{addr: "DIRECT"},
		dialFn: func(network, addr string) (net.Conn, error) {
			dialedTarget = addr
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				if addr == "web.local:80" {
					r := bufio.NewReader(s)
					tpr := textproto.NewReader(r)
					line, _ := tpr.ReadLine()
					_, _ = tpr.ReadMIMEHeader()
					_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"+line[:3]+"!")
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

	// 1. Authenticated CONNECT E2E.
	srv, err := NewHTTPServer("http://alice:s3cr3t@127.0.0.1:8080", pxy)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	dialer, err := NewHTTPDialer("http://alice:s3cr3t@127.0.0.1:8080", &mockDialer{
		addr: "PIPE",
		dial: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { srv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dialer.Addr() != "127.0.0.1:8080" {
		t.Fatalf("Addr() = %q", dialer.Addr())
	}

	c, err := dialer.Dial("tcp", "echo.test:443")
	if err != nil {
		t.Fatalf("CONNECT Dial error = %v", err)
	}
	if dialedTarget != "echo.test:443" {
		t.Fatalf("dialedTarget = %q, want echo.test:443", dialedTarget)
	}
	if _, err := io.WriteString(c, "hello-https"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello-https"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello-https" {
		t.Fatalf("CONNECT echo = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	// 2. Wrong password returns 407 error.
	badDialer, _ := NewHTTPDialer("http://alice:wrong@127.0.0.1:8080", &mockDialer{
		addr: "PIPE",
		dial: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { srv.Serve(s) })
			return c, nil
		},
	})
	if _, err := badDialer.Dial("tcp", "echo.test:443"); err == nil {
		t.Fatal("expected 407 auth failure")
	}
	wg.Wait()

	// 3. Plain HTTP GET proxy request.
	plainSrv, _ := NewHTTPServer("http://127.0.0.1:8080", pxy)
	c1, s1 := net.Pipe()
	wg.Go(func() { plainSrv.Serve(s1) })
	_, _ = io.WriteString(c1, "GET http://web.local/index HTTP/1.1\r\nHost: web.local\r\n\r\n")
	respBytes, err := io.ReadAll(c1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(respBytes), "200 OK") || !strings.HasSuffix(string(respBytes), "GET!") {
		t.Fatalf("plain HTTP GET response = %q", respBytes)
	}
	c1.Close()
	wg.Wait()

	// 4. pretend=true returns 404 Not Found.
	pretendSrv, _ := NewHTTPServer("http://127.0.0.1:8080?pretend=true", pxy)
	c2, s2 := net.Pipe()
	wg.Go(func() { pretendSrv.Serve(s2) })
	_, _ = io.WriteString(c2, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	pretendResp, _ := io.ReadAll(c2)
	if !strings.Contains(string(pretendResp), "404 Not Found") {
		t.Fatalf("pretend response = %q", pretendResp)
	}
	c2.Close()
	wg.Wait()

	// 5. Upstream dial error returns 502.
	failSrv, _ := NewHTTPServer("http://127.0.0.1:8080", &mockProxy{
		dialer: &mockDialer{addr: "ERR"},
		dialFn: func(string, string) (net.Conn, error) { return nil, errors.New("upstream down") },
	})
	c3, s3 := net.Pipe()
	wg.Go(func() { failSrv.Serve(s3) })
	_, _ = io.WriteString(c3, "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
	failResp, _ := io.ReadAll(c3)
	if !strings.Contains(string(failResp), "502 ERROR") {
		t.Fatalf("upstream error response = %q", failResp)
	}
	c3.Close()
	wg.Wait()
}
