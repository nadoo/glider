package obfs

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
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

func TestNewObfsValidation(t *testing.T) {
	if _, err := NewObfs("://bad", nil); err == nil {
		t.Fatal("NewObfs succeeded with bad URL")
	}
	if _, err := NewObfs("simple-obfs://1.2.3.4:80", nil); err == nil {
		t.Fatal("NewObfs succeeded without host parameter")
	}
	if _, err := NewObfs("simple-obfs://1.2.3.4:80?type=quic&host=a.com", nil); err == nil {
		t.Fatal("NewObfs succeeded with unknown type")
	}

	dEmpty, err := NewObfsDialer("simple-obfs://?host=cdn.example.com", &mockDialer{addr: "UP"})
	if err != nil || dEmpty.Addr() != "UP" {
		t.Fatalf("empty addr Dialer = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}
}

func TestHTTPObfs(t *testing.T) {
	var wg sync.WaitGroup
	var gotReq string
	d, err := NewObfsDialer("simple-obfs://1.2.3.4:80?type=http&host=cdn.test&uri=/ws&ua=CustomUA", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() {
				defer s.Close()
				r := bufio.NewReader(s)
				var hdr strings.Builder
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					hdr.WriteString(line)
					if line == "\r\n" {
						break
					}
				}
				gotReq = hdr.String()
				// Read client payload before writing response so unbuffered net.Pipe does not deadlock.
				payload := make([]byte, len("http-obfs-payload"))
				if _, err := io.ReadFull(r, payload); err != nil {
					return
				}
				_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
				_, _ = s.Write(payload)
			})
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := d.Dial("tcp", "ignored:80")
	if err != nil {
		t.Fatalf("HTTP obfs Dial error = %v", err)
	}
	if _, err := io.WriteString(c, "http-obfs-payload"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("http-obfs-payload"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "http-obfs-payload" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	if !strings.Contains(gotReq, "GET /ws HTTP/1.1\r\n") ||
		!strings.Contains(gotReq, "Host: cdn.test\r\n") ||
		!strings.Contains(gotReq, "User-Agent: CustomUA\r\n") {
		t.Fatalf("unexpected HTTP obfs request headers:\n%s", gotReq)
	}
}

func TestTLSObfs(t *testing.T) {
	var wg sync.WaitGroup
	var helloBytes []byte
	var secondChunk []byte

	d, err := NewObfsDialer("simple-obfs://1.2.3.4:443?type=tls&host=sni.test", &mockDialer{
		addr: "PIPE",
		dial: func(string, string) (net.Conn, error) {
			c, s := net.Pipe()
			wg.Go(func() {
				defer s.Close()
				// 1. Read ClientHello record (type 0x16, version 0x0301, len16).
				var recHdr [5]byte
				if _, err := io.ReadFull(s, recHdr[:]); err != nil {
					return
				}
				recLen := binary.BigEndian.Uint16(recHdr[3:5])
				helloBytes = make([]byte, 5+int(recLen))
				copy(helloBytes[:5], recHdr[:])
				if _, err := io.ReadFull(s, helloBytes[5:]); err != nil {
					return
				}

				// 2. Read chunked Application Data records (>8192 bytes).
				for {
					var appHdr [5]byte
					if _, err := io.ReadFull(s, appHdr[:]); err != nil {
						return
					}
					appLen := int(binary.BigEndian.Uint16(appHdr[3:5]))
					buf := make([]byte, appLen)
					if _, err := io.ReadFull(s, buf); err != nil {
						return
					}
					secondChunk = append(secondChunk, buf...)
					if len(secondChunk) >= 9000 {
						break
					}
				}

				// 3. Send 102-byte dummy ServerHello+CCS + 1 app data record.
				dummyServerHello := make([]byte, 102)
				_, _ = s.Write(dummyServerHello)
				reply := []byte("tls-obfs-reply")
				var rHdr [5]byte
				rHdr[0], rHdr[1], rHdr[2] = 0x17, 0x03, 0x03
				binary.BigEndian.PutUint16(rHdr[3:5], uint16(len(reply)))
				_, _ = s.Write(append(rHdr[:], reply...))
			})
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := d.Dial("tcp", "ignored:443")
	if err != nil {
		t.Fatalf("TLS obfs Dial error = %v", err)
	}

	// First Write embeds payload inside ClientHello SessionTicket extension.
	firstPayload := []byte("first-hello-data")
	if n, err := c.Write(firstPayload); err != nil || n != len(firstPayload) {
		t.Fatalf("first Write = %d, %v", n, err)
	}

	// Second Write exceeds 8192-byte chunkSize to verify multi-record chunking.
	bigPayload := bytes.Repeat([]byte("A"), 9000)
	if n, err := c.Write(bigPayload); err != nil || n != len(bigPayload) {
		t.Fatalf("second Write = %d, %v", n, err)
	}

	got := make([]byte, len("tls-obfs-reply"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "tls-obfs-reply" {
		t.Fatalf("Read = %q, %v", got, err)
	}
	c.Close()
	wg.Wait()

	if helloBytes[0] != 0x16 || !bytes.Contains(helloBytes, firstPayload) || !bytes.Contains(helloBytes, []byte("sni.test")) {
		t.Fatalf("ClientHello missing expected fields")
	}
	if !bytes.Equal(secondChunk, bigPayload) {
		t.Fatalf("chunked payload mismatch (got=%d want=%d)", len(secondChunk), len(bigPayload))
	}
}
