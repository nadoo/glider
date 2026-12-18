package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	stdssh "golang.org/x/crypto/ssh"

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

type memPipeConn struct {
	r, w *memPipeBuf
}

func newBufferedPipe() (net.Conn, net.Conn) {
	c2s, s2c := newMemPipeBuf(), newMemPipeBuf()
	return &memPipeConn{r: s2c, w: c2s}, &memPipeConn{r: c2s, w: s2c}
}

func (c *memPipeConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *memPipeConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *memPipeConn) Close() error                     { c.r.Close(); c.w.Close(); return nil }
func (c *memPipeConn) LocalAddr() net.Addr              { return memAddr("127.0.0.1:10000") }
func (c *memPipeConn) RemoteAddr() net.Addr             { return memAddr("127.0.0.1:2222") }
func (c *memPipeConn) SetDeadline(time.Time) error      { return nil }
func (c *memPipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPipeConn) SetWriteDeadline(time.Time) error { return nil }

type mockDialer struct {
	addr   string
	closed atomic.Bool
	dial   func(network, addr string) (net.Conn, error)
}

func (d *mockDialer) Addr() string { return d.addr }
func (d *mockDialer) Dial(network, addr string) (net.Conn, error) {
	if d.closed.Load() {
		return nil, net.ErrClosed
	}
	return d.dial(network, addr)
}
func (d *mockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

func writeEd25519KeyFiles(t *testing.T) (stdssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := stdssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := stdssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return signer, keyPath
}

func startInProcessSSHServer(s *stdssh.ServerConfig, conn net.Conn) {
	go func() {
		sConn, chans, reqs, err := stdssh.NewServerConn(conn, s)
		if err != nil {
			conn.Close()
			return
		}
		defer sConn.Close()
		go stdssh.DiscardRequests(reqs)

		for newChan := range chans {
			if newChan.ChannelType() != "direct-tcpip" {
				_ = newChan.Reject(stdssh.UnknownChannelType, "unknown channel type")
				continue
			}
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			go stdssh.DiscardRequests(requests)
			go func(c stdssh.Channel) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(ch)
		}
	}()
}

func TestSSHConstructorsAndE2E(t *testing.T) {
	if _, err := NewSSH("://bad", nil, nil); err == nil {
		t.Fatal("NewSSH succeeded with bad URL")
	}
	if _, err := NewSSH("ssh://root@127.0.0.1:22?timeout=abc", nil, nil); err == nil {
		t.Fatal("NewSSH succeeded with invalid timeout")
	}
	if _, err := NewSSH("ssh://root@127.0.0.1:22?key="+filepath.Join(t.TempDir(), "missing"), nil, nil); err == nil {
		t.Fatal("NewSSH succeeded with missing key file")
	}
	badKey := filepath.Join(t.TempDir(), "badkey")
	_ = os.WriteFile(badKey, []byte("invalid pem"), 0o600)
	if _, err := NewSSH("ssh://root@127.0.0.1:22?key="+badKey, nil, nil); err == nil {
		t.Fatal("NewSSH succeeded with invalid key file")
	}

	dDefault, err := NewSSHDialer("ssh://127.0.0.1", &mockDialer{addr: "UP"})
	if err != nil {
		t.Fatal(err)
	}
	if dDefault.Addr() != "127.0.0.1:22" || dDefault.(*SSH).config.User != "root" {
		t.Fatalf("unexpected defaults: addr=%q user=%q", dDefault.Addr(), dDefault.(*SSH).config.User)
	}
	if _, err := dDefault.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP = %v, want ErrNotSupported", err)
	}

	hostSigner, _ := writeEd25519KeyFiles(t)
	cliSigner, cliKeyPath := writeEd25519KeyFiles(t)

	for _, tc := range []struct {
		name string
		url  string
	}{
		{"password auth", "ssh://alice:secret@127.0.0.1:2222?timeout=2"},
		{"key auth", "ssh://alice@127.0.0.1:2222?timeout=2&key=" + cliKeyPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvCfg := &stdssh.ServerConfig{
				PasswordCallback: func(c stdssh.ConnMetadata, pass []byte) (*stdssh.Permissions, error) {
					if c.User() == "alice" && string(pass) == "secret" {
						return nil, nil
					}
					return nil, errors.New("bad password")
				},
				PublicKeyCallback: func(c stdssh.ConnMetadata, key stdssh.PublicKey) (*stdssh.Permissions, error) {
					if c.User() == "alice" && string(key.Marshal()) == string(cliSigner.PublicKey().Marshal()) {
						return nil, nil
					}
					return nil, errors.New("bad key")
				},
			}
			srvCfg.AddHostKey(hostSigner)

			var mu sync.Mutex
			var conns []net.Conn
			md := &mockDialer{
				addr: "PIPE",
				dial: func(string, string) (net.Conn, error) {
					c, s := newBufferedPipe()
					mu.Lock()
					conns = append(conns, c, s)
					mu.Unlock()
					startInProcessSSHServer(srvCfg, s)
					return c, nil
				},
			}
			t.Cleanup(func() {
				md.closed.Store(true)
				mu.Lock()
				for _, c := range conns {
					_ = c.Close()
				}
				mu.Unlock()
			})

			d, err := NewSSHDialer(tc.url, md)
			if err != nil {
				t.Fatal(err)
			}
			ch, err := d.Dial("tcp", "echo.internal:80")
			if err != nil {
				t.Fatalf("SSH Dial error = %v", err)
			}
			msg := []byte("ssh-tunnel-echo")
			if _, err := ch.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(ch, got); err != nil || string(got) != string(msg) {
				t.Fatalf("echo = %q, %v", got, err)
			}
			ch.Close()
		})
	}
}
