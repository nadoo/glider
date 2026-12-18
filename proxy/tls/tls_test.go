package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func writeTestCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost", "tls.example"},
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

func TestTLSDialerAndServer(t *testing.T) {
	if _, err := NewTLS("://bad", nil, nil); err == nil {
		t.Fatal("NewTLS succeeded with invalid URL")
	}

	certPath, keyPath := writeTestCert(t)
	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Constructor checks and errors.
	if _, err := NewTLSDialer("tls://host?cert="+filepath.Join(t.TempDir(), "missing.pem"), &mockDialer{addr: "UP"}); err == nil {
		t.Fatal("NewTLSDialer succeeded with missing cert")
	}
	if _, err := NewTLSDialer("tls://host?cert="+badPEM, &mockDialer{addr: "UP"}); err == nil {
		t.Fatal("NewTLSDialer succeeded with invalid cert PEM")
	}
	if _, err := NewTLSServer("tls://:443", &mockProxy{}); err == nil {
		t.Fatal("NewTLSServer succeeded without cert/key")
	}
	if _, err := NewTLSServer("tls://:443?cert="+badPEM+"&key="+keyPath, &mockProxy{}); err == nil {
		t.Fatal("NewTLSServer succeeded with invalid keypair")
	}
	if _, err := NewTLSServer("tls://:443?cert="+certPath+"&key="+keyPath+",unknown_xyz://", &mockProxy{}); err == nil {
		t.Fatal("NewTLSServer succeeded with unknown chained server")
	}

	dDefaultPort, err := NewTLSDialer("tls://example.com", &mockDialer{addr: "UP"})
	if err != nil || dDefaultPort.Addr() != "example.com:443" {
		t.Fatalf("default port Addr() = %q, %v", dDefaultPort.Addr(), err)
	}
	if _, err := dDefaultPort.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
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

	srv, err := NewTLSServer("tls://127.0.0.1:8443?cert="+certPath+"&key="+keyPath+"&alpn=h2", pxy)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verified cert + matching serverName + ALPN.
	var wg sync.WaitGroup
	dVerified, err := NewTLSDialer("tls://127.0.0.1:8443?serverName=tls.example&cert="+certPath+"&alpn=h2", &mockDialer{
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

	c, err := dVerified.Dial("tcp", "ignored:80")
	if err != nil {
		t.Fatalf("verified TLS Dial error = %v", err)
	}
	msg := []byte("tls-echo-verified")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	// 2. skipVerify=true with chained server.
	chainedSrv, err := NewTLSServer("tls://127.0.0.1:8443?cert="+certPath+"&key="+keyPath+",tcp://127.0.0.1:1", pxy)
	if err != nil {
		t.Fatal(err)
	}
	dSkip, err := NewTLSDialer("tls://127.0.0.1:8443?skipVerify=true", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { chainedSrv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cSkip, err := dSkip.Dial("tcp", "ignored:80")
	if err != nil {
		t.Fatalf("skipVerify TLS Dial error = %v", err)
	}
	if _, err := cSkip.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(cSkip, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("chained echo = %q, %v", got, err)
	}
	cSkip.Close()
	wg.Wait()

	// 3. Untrusted cert fails handshake.
	failSrv, _ := NewTLSServer("tls://127.0.0.1:8443?cert="+certPath+"&key="+keyPath, &mockProxy{
		dialer: &mockDialer{
			addr: "FAIL",
			dial: func(string, string) (net.Conn, error) { return nil, errors.New("not used") },
		},
	})
	dUntrusted, _ := NewTLSDialer("tls://127.0.0.1:8443?serverName=tls.example", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { failSrv.Serve(s) })
			return c, nil
		},
	})
	if uc, err := dUntrusted.Dial("tcp", "ignored:80"); err == nil {
		uc.Close()
		t.Fatal("expected TLS verification failure for untrusted cert")
	} else if uc != nil {
		uc.Close()
	}
	wg.Wait()
}
