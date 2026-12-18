package trojan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nadoo/glider/pkg/socks"
	"github.com/nadoo/glider/proxy"
)

type memAddr string

func (a memAddr) Network() string { return "tcp" }
func (a memAddr) String() string  { return string(a) }

type memPipeBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newMemPipeBuf() *memPipeBuf {
	b := &memPipeBuf{}
	b.cond = sync.NewCond(&b.mu)
	return b
}
func (b *memPipeBuf) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.buf) == 0 {
		if b.closed {
			return 0, io.EOF
		}
		b.cond.Wait()
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}
func (b *memPipeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	b.buf = append(b.buf, p...)
	b.cond.Broadcast()
	return len(p), nil
}
func (b *memPipeBuf) Close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

type memPipeConn struct{ r, w *memPipeBuf }

func newBufferedPipe() (net.Conn, net.Conn) {
	c2s, s2c := newMemPipeBuf(), newMemPipeBuf()
	return &memPipeConn{r: s2c, w: c2s}, &memPipeConn{r: c2s, w: s2c}
}
func (c *memPipeConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *memPipeConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *memPipeConn) Close() error                     { c.r.Close(); c.w.Close(); return nil }
func (c *memPipeConn) LocalAddr() net.Addr              { return memAddr("127.0.0.1:443") }
func (c *memPipeConn) RemoteAddr() net.Addr             { return memAddr("127.0.0.1:50000") }
func (c *memPipeConn) SetDeadline(time.Time) error      { return nil }
func (c *memPipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPipeConn) SetWriteDeadline(time.Time) error { return nil }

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

func writeTestCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost", "trojan.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestTrojanConstructorsAndPktConn(t *testing.T) {
	for _, bad := range []string{"://bad", "trojan://127.0.0.1:443", "trojanc://127.0.0.1:443"} {
		if _, err := NewTrojan(bad, nil, nil); err == nil {
			t.Fatalf("NewTrojan(%q) succeeded, want error", bad)
		}
	}
	if _, err := NewTrojanServer("trojan://secret@127.0.0.1:443", &mockProxy{}); err == nil {
		t.Fatal("NewTrojanServer succeeded without cert/key")
	}

	dDefault, err := NewTrojanDialer("trojan://secret@example.com", &mockDialer{addr: "BASE"})
	if err != nil || dDefault.Addr() != "example.com:443" {
		t.Fatalf("default port = %v, %v", dDefault, err)
	}
	dEmpty, err := NewClearTextDialer("trojanc://secret@", &mockDialer{addr: "UP"})
	if err != nil || dEmpty.Addr() != "UP" {
		t.Fatalf("empty addr = %v, %v", dEmpty, err)
	}

	// PktConn round-trip and error checks over buffered pipe.
	c1, c2 := newBufferedPipe()
	defer c1.Close()
	defer c2.Close()

	pc1 := NewPktConn(c1, socks.ParseAddr("8.8.8.8:53"))
	pc2 := NewPktConn(c2, nil)

	if n, err := pc1.WriteTo([]byte("uot-ping"), nil); err != nil || n != 8 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	buf := make([]byte, 128)
	n, addr, err := pc2.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "uot-ping" || addr.String() != "8.8.8.8:53" {
		t.Fatalf("ReadFrom = %q, %v, %v", buf[:n], addr, err)
	}

	if _, err := pc2.WriteTo([]byte("x"), nil); err == nil {
		t.Fatal("WriteTo succeeded with nil target")
	}
	if _, err := pc1.WriteTo([]byte("reply"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pc2.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("ReadFrom succeeded with 1-byte buffer")
	}
}

func TestTrojanClearTextTLSFallbackAndUoT(t *testing.T) {
	echoBackend := &mockDialer{
		addr: "DIRECT",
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
	}

	// 1. Cleartext TCP + fallback on bad password.
	var fallbackSaw string
	fbProxy := &mockProxy{
		dialer: &mockDialer{
			addr: "PROXY_UP",
			dial: func(network, addr string) (net.Conn, error) {
				if addr == "fb.local:80" {
					c, s := net.Pipe()
					go func() {
						defer s.Close()
						buf := make([]byte, 128)
						n, err := s.Read(buf)
						if err == nil && n > 0 {
							fallbackSaw = string(buf[:n])
							_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
						}
					}()
					return c, nil
				}
				return echoBackend.Dial(network, addr)
			},
		},
	}

	srvClear, err := NewClearTextServer("trojanc://secret@127.0.0.1:443?fallback=fb.local:80", fbProxy)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	dClear, err := NewClearTextDialer("trojanc://secret@127.0.0.1:443", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := newBufferedPipe()
			wg.Go(func() { srvClear.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := dClear.Dial("tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "trojan-ok")
	got := make([]byte, 9)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "trojan-ok" {
		t.Fatalf("cleartext echo = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	// Fallback replay of non-trojan HTTP request.
	fc1, fc2 := newBufferedPipe()
	wg.Go(func() { srvClear.Serve(fc2) })
	_, _ = io.WriteString(fc1, "GET /probe HTTP/1.1\r\n\r\n"+string(make([]byte, 40)))
	fbResp := make([]byte, len("HTTP/1.1 200 OK\r\n\r\n"))
	if _, err := io.ReadFull(fc1, fbResp); err != nil {
		t.Fatalf("fallback read error = %v", err)
	}
	fc1.Close()
	wg.Wait()
	if fallbackSaw == "" {
		t.Fatal("fallback did not receive replayed headBuf")
	}

	// 2. Non-DIRECT UoT forwarding (dialer.Addr() != "DIRECT" calls dialer.Dial("udp", target)).
	var udpNet string
	uotProxy := &mockProxy{
		dialer: &mockDialer{
			addr: "CHAINED",
			dial: func(network, addr string) (net.Conn, error) {
				udpNet = network
				c, s := net.Pipe()
				go func() {
					defer s.Close()
					pc := NewPktConn(s, nil)
					buf := make([]byte, 128)
					if n, target, err := pc.ReadFrom(buf); err == nil {
						_, _ = pc.WriteTo(buf[:n], target)
					}
				}()
				return c, nil
			},
		},
	}
	uotSrv, _ := NewClearTextServer("trojanc://secret@127.0.0.1:443", uotProxy)
	uotDialer, _ := NewClearTextDialer("trojanc://secret@127.0.0.1:443", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := newBufferedPipe()
			wg.Go(func() { uotSrv.Serve(s) })
			return c, nil
		},
	})
	pc, err := uotDialer.DialUDP("udp", "8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte("uot-chained"), nil); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, _, err := pc.ReadFrom(ubuf)
	if err != nil || string(ubuf[:n]) != "uot-chained" || udpNet != "udp" {
		t.Fatalf("UoT chained = %q, %v (net=%q)", ubuf[:n], err, udpNet)
	}
	pc.Close()
	wg.Wait()

	// 3. TLS E2E (cert + serverName + skipVerify + untrusted failure).
	certPath, keyPath := writeTestCert(t)
	tlsSrv, err := NewTrojanServer("trojan://secret@127.0.0.1:443?cert="+certPath+"&key="+keyPath, &mockProxy{dialer: echoBackend})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		cliURL   string
		wantFail bool
	}{
		{"verified cert", "trojan://secret@127.0.0.1:443?serverName=trojan.test&cert=" + certPath, false},
		{"skipVerify", "trojan://secret@127.0.0.1:443?skipVerify=true", false},
		{"untrusted cert", "trojan://secret@127.0.0.1:443?serverName=trojan.test", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dTLS, err := NewTrojanDialer(tc.cliURL, &mockDialer{
				addr: "PIPE",
				dial: func(string, string) (net.Conn, error) {
					c, s := newBufferedPipe()
					wg.Go(func() { tlsSrv.Serve(s) })
					return c, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			tcConn, err := dTLS.Dial("tcp", "example.com:443")
			if tc.wantFail {
				if err == nil {
					tcConn.Close()
					t.Fatal("expected TLS verification error")
				}
				wg.Wait()
				return
			}
			if err != nil {
				t.Fatalf("TLS Dial error = %v", err)
			}
			_, _ = io.WriteString(tcConn, "tls-ok")
			out := make([]byte, 6)
			if _, err := io.ReadFull(tcConn, out); err != nil || string(out) != "tls-ok" {
				t.Fatalf("TLS echo = %q, %v", out, err)
			}
			tcConn.Close()
			wg.Wait()
		})
	}
}
