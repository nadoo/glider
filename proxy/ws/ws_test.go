package ws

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
		DNSNames:     []string{"localhost", "ws.example"},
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

func TestFrameWriterAndReader(t *testing.T) {
	for _, tc := range []struct {
		name   string
		size   int
		masked bool
	}{
		{"small masked", 25, true},
		{"medium16 masked", 1024, true},
		{"large64 masked", 70000, true},
		{"small unmasked", 25, false},
		{"medium16 unmasked", 1024, false},
		{"large64 unmasked", 70000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := make([]byte, tc.size)
			if _, err := io.ReadFull(rand.Reader, payload); err != nil {
				t.Fatal(err)
			}

			var wire bytes.Buffer
			fw := FrameWriter(&wire, !tc.masked)
			n, err := fw.Write(payload)
			if err != nil || n != len(payload) {
				t.Fatalf("FrameWriter.Write = %d, %v", n, err)
			}

			fr := FrameReader(&wire, tc.masked)
			var got bytes.Buffer
			chunk := make([]byte, 7) // odd size to exercise maskOffset across reads
			for got.Len() < len(payload) {
				rn, err := fr.Read(chunk)
				if rn > 0 {
					got.Write(chunk[:rn])
				}
				if err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					t.Fatalf("FrameReader.Read error = %v", err)
				}
			}
			if !bytes.Equal(got.Bytes(), payload) {
				t.Fatalf("decoded payload mismatch (got=%d want=%d)", got.Len(), len(payload))
			}
		})
	}
}

func TestWSAndWSSE2E(t *testing.T) {
	if _, err := NewWSDialer("://bad", nil); err == nil {
		t.Fatal("NewWSDialer succeeded with bad URL")
	}
	if _, err := NewWSSDialer("://bad", nil); err == nil {
		t.Fatal("NewWSSDialer succeeded with bad URL")
	}
	if _, err := NewWSSServer("wss://:443", &mockProxy{}); err == nil {
		t.Fatal("NewWSSServer succeeded without cert/key")
	}

	dEmpty, err := NewWSDialer("ws://", &mockDialer{addr: "BASE:8080"})
	if err != nil || dEmpty.Addr() != "BASE:8080" {
		t.Fatalf("empty ws Dialer = %v, %v", dEmpty, err)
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

	// 1. Plain WS E2E (with host, path, origin).
	wsSrv, err := NewWSServer("ws://127.0.0.1:8080/tunnel?host=ws.local", pxy)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wsDialer, err := NewWSDialer("ws://127.0.0.1:8080/tunnel?host=ws.local&origin=app.local", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { wsSrv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := wsDialer.Dial("tcp", "ignored:80")
	if err != nil {
		t.Fatalf("WS Dial error = %v", err)
	}
	msg := []byte("websocket-payload")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("WS echo = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	// 2. WSS E2E with ephemeral cert & chained server.
	certPath, keyPath := writeTestCert(t)
	wssSrv, err := NewWSSServer("wss://127.0.0.1:8443/ws?cert="+certPath+"&key="+keyPath+",tcp://127.0.0.1:1", pxy)
	if err != nil {
		t.Fatal(err)
	}
	wssDialer, err := NewWSSDialer("wss://127.0.0.1:8443/ws?serverName=ws.example&cert="+certPath, &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() { wssSrv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cw, err := wssDialer.Dial("tcp", "ignored:443")
	if err != nil {
		t.Fatalf("WSS Dial error = %v", err)
	}
	if _, err := cw.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(cw, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("WSS echo = %q, %v", got, err)
	}
	cw.Close()
	wg.Wait()

	// 3. Client handshake rejection on non-101 response.
	badDialer, _ := NewWSDialer("ws://127.0.0.1:8080/", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				_, _ = s.Read(make([]byte, 512))
				_, _ = io.WriteString(s, "HTTP/1.1 400 Bad Request\r\n\r\n")
			}()
			return c, nil
		},
	})
	if bc, err := badDialer.Dial("tcp", "x:80"); err == nil {
		bc.Close()
		t.Fatal("expected WS handshake error on 400")
	} else if bc != nil {
		bc.Close()
	}
}
