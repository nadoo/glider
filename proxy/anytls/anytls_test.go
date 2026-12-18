package anytls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nadoo/glider/pkg/socks"
	"github.com/nadoo/glider/proxy"
)

type memPacket struct {
	data []byte
	addr net.Addr
}

type memPacketConn struct {
	in     chan memPacket
	out    chan memPacket
	mu     sync.Mutex
	closed bool
	dl     time.Time
}

func newMemPacketConn() *memPacketConn {
	return &memPacketConn{in: make(chan memPacket, 8), out: make(chan memPacket, 8)}
}

func (m *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	m.mu.Lock()
	dl := m.dl
	m.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt, ok := <-m.in:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		return copy(p, pkt.data), pkt.addr, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (m *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	m.out <- memPacket{data: append([]byte(nil), p...), addr: addr}
	return len(p), nil
}

func (m *memPacketConn) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.in)
	}
	m.mu.Unlock()
	return nil
}
func (m *memPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (m *memPacketConn) SetDeadline(t time.Time) error { return m.SetReadDeadline(t) }
func (m *memPacketConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.dl = t
	m.mu.Unlock()
	return nil
}
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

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

func writeTestCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost", "anytls.test"},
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

func TestPaddingSettingsAndProtocol(t *testing.T) {
	// padding.go
	psDefault, err := parsePaddingScheme("")
	if err != nil || psDefault.authPaddingLen() != 30 || len(psDefault.md5()) != 32 {
		t.Fatalf("default padding unexpected: %+v, err=%v", psDefault, err)
	}
	psCustom, err := parsePaddingScheme("0=10-20,c,30-40\n1=5-5")
	if err != nil || psCustom.authPaddingLen() != 10 {
		t.Fatalf("custom padding unexpected: %+v, err=%v", psCustom, err)
	}
	for _, bad := range []string{"badline", "0=10", "0=a-b", "0=10-a", "0=-1-5", "0=20-10", "0=0-70000"} {
		if _, err := parsePaddingScheme(bad); err == nil {
			t.Fatalf("parsePaddingScheme(%q) succeeded, want error", bad)
		}
	}

	// settings.go
	encoded := clientSettings(psDefault)
	parsed := parseSettings(encoded)
	if settingsVersion(parsed) != protocolVersion || parsed["client"] != "glider-anytls" || parsed["padding-md5"] != psDefault.md5() {
		t.Fatalf("parsed clientSettings = %+v", parsed)
	}
	if got := settingsVersion(parseSettings([]byte("ignored\nk=v\n"))); got != 1 {
		t.Fatalf("default settingsVersion = %d, want 1", got)
	}
	if got := string(encodeSettings(map[string]string{"v": "2", "extra": "1"})); !strings.HasPrefix(got, "v=2\n") || !strings.Contains(got, "extra=1") {
		t.Fatalf("encodeSettings = %q", got)
	}
	if got := settingsVersion(parseSettings(serverSettings())); got != protocolVersion {
		t.Fatalf("serverSettings version = %d", got)
	}

	// protocol.go: writeAuth / readAuth / writeFrame / readFrame.
	var authBuf bytes.Buffer
	if err := writeAuth(&authBuf, "pass123", 12); err != nil {
		t.Fatal(err)
	}
	if err := readAuth(bytes.NewReader(authBuf.Bytes()), "pass123"); err != nil {
		t.Fatalf("readAuth error = %v", err)
	}
	if err := readAuth(bytes.NewReader(authBuf.Bytes()), "wrong"); err == nil {
		t.Fatal("readAuth succeeded with wrong password")
	}
	if err := writeAuth(&authBuf, "pass", -1); err == nil {
		t.Fatal("writeAuth succeeded with padding -1")
	}
	if err := writeAuth(&authBuf, "pass", 65536); err == nil {
		t.Fatal("writeAuth succeeded with padding 65536")
	}

	var frameBuf bytes.Buffer
	if n, err := writeFrame(&frameBuf, frame{command: cmdPSH, streamID: 7, data: []byte("hello")}); err != nil || n != 5 {
		t.Fatalf("writeFrame = %d, %v", n, err)
	}
	f, err := readFrame(&frameBuf)
	if err != nil || f.command != cmdPSH || f.streamID != 7 || string(f.data) != "hello" {
		t.Fatalf("readFrame = %+v, %v", f, err)
	}
	if _, err := writeFrame(&frameBuf, frame{command: cmdPSH, data: make([]byte, maxFrameData+1)}); err == nil {
		t.Fatal("writeFrame accepted >maxFrameData")
	}
	if _, err := writeFrame(shortWriter{}, frame{command: cmdPSH, data: []byte("abc")}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeFrame short write = %v, want ErrShortWrite", err)
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestPacketHelpersAndSessionHandleFrame(t *testing.T) {
	// packet.go
	c1, c2 := newBufferedPipe()
	defer c1.Close()
	defer c2.Close()

	tgt := socks.ParseAddr("8.8.8.8:53")
	if err := writeUOTV2Request(c1, tgt); err != nil {
		t.Fatal(err)
	}
	gotTgt, err := readUOTV2Request(c2)
	if err != nil || !bytes.Equal(gotTgt, tgt) {
		t.Fatalf("readUOTV2Request = %x, %v", gotTgt, err)
	}
	if err := writeUOTV2Request(c1, nil); err == nil {
		t.Fatal("writeUOTV2Request accepted nil target")
	}
	_, _ = c1.Write([]byte{2}) // non-connect format
	if _, err := readUOTV2Request(c2); err == nil {
		t.Fatal("readUOTV2Request accepted non-1 connect byte")
	}

	upc1 := newUOTPacketConn(c1, tgt)
	upc2 := newUOTPacketConn(c2, tgt)
	_ = upc1.SetDeadline(time.Time{})
	_ = upc1.SetReadDeadline(time.Time{})
	_ = upc1.SetWriteDeadline(time.Time{})

	if n, err := upc1.WriteTo([]byte("dns"), nil); err != nil || n != 3 {
		t.Fatalf("uot WriteTo = %d, %v", n, err)
	}
	buf := make([]byte, 32)
	n, addr, err := upc2.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "dns" || addr.String() != "8.8.8.8:53" {
		t.Fatalf("uot ReadFrom = %q, %v, %v", buf[:n], addr, err)
	}
	if _, _, err := upc2.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("ReadFrom accepted 1-byte buffer")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], 20)
	_, _ = c1.Write(hdr[:])
	if _, _, err := upc2.ReadFrom(make([]byte, 4)); err == nil {
		t.Fatal("ReadFrom accepted buffer shorter than frame length")
	}

	// session.go handleFrame branches.
	s, peer := testSession(t)
	s.start()

	// cmdSYN before cmdSettings triggers cmdAlert and closes session.
	if _, err := writeFrame(peer, frame{command: cmdSYN, streamID: 1}); err != nil {
		t.Fatal(err)
	}
	alertFrame, err := readFrame(peer)
	if err != nil || alertFrame.command != cmdAlert {
		t.Fatalf("expected cmdAlert, got %+v, %v", alertFrame, err)
	}

	// Valid settings v2 -> cmdServerSettings + heartRequest -> heartResponse + waste/update/serverSettings.
	cPipe2, peer2 := newBufferedPipe()
	s2 := newSession(cPipe2)
	t.Cleanup(func() {
		s2.Close()
		peer2.Close()
	})
	s2.start()
	for _, cmd := range []frame{
		{command: cmdSettings, data: clientSettings(paddingScheme{raw: "0=0-0"})},
		{command: cmdWaste, data: []byte("pad")},
		{command: cmdServerSettings},
		{command: cmdUpdatePaddingScheme},
		{command: cmdHeartResponse},
		{command: cmdHeartRequest, streamID: 9},
	} {
		if _, err := writeFrame(peer2, cmd); err != nil {
			t.Fatal(err)
		}
	}
	f1, err := readFrame(peer2)
	if err != nil || f1.command != cmdServerSettings {
		t.Fatalf("expected cmdServerSettings, got %+v, %v", f1, err)
	}
	f2, err := readFrame(peer2)
	if err != nil || f2.command != cmdHeartResponse || f2.streamID != 9 {
		t.Fatalf("expected cmdHeartResponse(9), got %+v, %v", f2, err)
	}

	// cmdAlert closes session cleanly.
	_, _ = writeFrame(peer2, frame{command: cmdAlert, data: []byte("bye")})
	<-s2.done
	if !strings.Contains(s2.Err().Error(), "bye") {
		t.Fatalf("session Err = %v", s2.Err())
	}

	// Unknown command returns error.
	s3, _ := testSession(t)
	if err := s3.handleFrame(frame{command: 250}); err == nil {
		t.Fatal("handleFrame accepted unknown command")
	}
}

func TestAnyTLSConstructorsTLSUoTFallbackAndIdlePool(t *testing.T) {
	certPath, keyPath := writeTestCert(t)
	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badPEM, []byte("invalid"), 0o600)

	for _, bad := range []string{
		"://bad",
		"anytls://127.0.0.1:443", // missing password
		"anytls://secret@127.0.0.1:443?synackTimeout=bad",
		"anytls://secret@127.0.0.1:443?idleSessionTimeout=bad",
		"anytls://secret@127.0.0.1:443?paddingScheme=bad",
	} {
		if _, err := NewAnyTLS(bad, nil, nil); err == nil {
			t.Fatalf("NewAnyTLS(%q) succeeded, want error", bad)
		}
	}
	if _, err := NewAnyTLSDialer("anytls://secret@h:443?cert="+filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Fatal("NewAnyTLSDialer succeeded with missing cert")
	}
	if _, err := NewAnyTLSDialer("anytls://secret@h:443?cert="+badPEM, nil); err == nil {
		t.Fatal("NewAnyTLSDialer succeeded with bad cert")
	}
	if _, err := NewAnyTLSServer("anytls://secret@h:443", nil); err == nil {
		t.Fatal("NewAnyTLSServer succeeded without cert/key")
	}
	if _, err := NewAnyTLSServer("anytls://secret@h:443?cert="+badPEM+"&key="+keyPath, nil); err == nil {
		t.Fatal("NewAnyTLSServer succeeded with bad keypair")
	}

	dDef, err := NewAnyTLSDialer("anytls://secret@example.com", &pipeDialer{})
	if err != nil || dDef.Addr() != "example.com:443" {
		t.Fatalf("default Addr = %q, %v", dDef.Addr(), err)
	}
	if _, err := dDef.Dial("udp", "1.2.3.4:80"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("Dial(udp) = %v, want ErrNotSupported", err)
	}
	if _, err := dDef.DialUDP("tcp", "1.2.3.4:80"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("DialUDP(tcp) = %v, want ErrNotSupported", err)
	}
	if _, err := dDef.Dial("tcp", "bad-addr"); err == nil {
		t.Fatal("Dial(bad-addr) succeeded")
	}
	if _, err := dDef.DialUDP("udp", "bad-addr"); err == nil {
		t.Fatal("DialUDP(bad-addr) succeeded")
	}

	// 1. UoT v2 E2E over buffered pipe + memPacketConn.
	udpTargetPC := newMemPacketConn()
	tp := newEchoProxy()
	tp.dialer.dial = func(network, addr string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 4096)
			if n, err := s.Read(buf); err == nil && n > 0 {
				_, _ = s.Write(buf[:n])
			}
		}()
		return c, nil
	}
	srvClear, _ := NewClearTextServer("anytlsc://secret@pipe.local:443", &uotMockProxy{testProxy: tp, pc: udpTargetPC})
	var srvWG sync.WaitGroup
	var clearConns []net.Conn
	var clearMu sync.Mutex
	t.Cleanup(func() {
		clearMu.Lock()
		for _, c := range clearConns {
			_ = c.Close()
		}
		clearMu.Unlock()
	})
	dClear, _ := NewClearTextDialer("anytlsc://secret@pipe.local:443", &pipeDialer{
		dial: func(string, string) (net.Conn, error) {
			c, s := newBufferedPipe()
			clearMu.Lock()
			clearConns = append(clearConns, c, s)
			clearMu.Unlock()
			srvWG.Go(func() { srvClear.Serve(s) })
			return c, nil
		},
	})
	pc, err := dClear.DialUDP("udp", "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialUDP error = %v", err)
	}
	if _, err := pc.WriteTo([]byte("anytls-uot"), nil); err != nil {
		t.Fatal(err)
	}
	out := <-udpTargetPC.out
	if string(out.data) != "anytls-uot" {
		t.Fatalf("UoT server wrote %q", out.data)
	}
	udpTargetPC.in <- memPacket{data: []byte("uot-reply"), addr: &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}}
	rbuf := make([]byte, 64)
	n, _, err := pc.ReadFrom(rbuf)
	if err != nil || string(rbuf[:n]) != "uot-reply" {
		t.Fatalf("UoT ReadFrom = %q, %v", rbuf[:n], err)
	}
	pc.Close()
	udpTargetPC.Close()
	for ss := dClear.(*AnyTLS).popIdleSession(); ss != nil; ss = dClear.(*AnyTLS).popIdleSession() {
		ss.Close()
	}
	clearMu.Lock()
	for _, c := range clearConns {
		_ = c.Close()
	}
	clearMu.Unlock()
	srvWG.Wait()

	// 2. TLS E2E + auth fallback.
	var fbSaw atomic.Bool
	fbProxy := newEchoProxy()
	fbProxy.dialer.dial = func(network, addr string) (net.Conn, error) {
		if addr == "fb.local:80" {
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				buf := make([]byte, 128)
				if n, err := s.Read(buf); err == nil && n > 0 {
					fbSaw.Store(true)
					_, _ = s.Write([]byte("FB-OK"))
				}
			}()
			return c, nil
		}
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 4096)
			if n, err := s.Read(buf); err == nil && n > 0 {
				_, _ = s.Write(buf[:n])
			}
		}()
		return c, nil
	}

	tlsSrv, err := NewAnyTLSServer("anytls://secret@127.0.0.1:443?cert="+certPath+"&key="+keyPath+"&fallback=fb.local:80", fbProxy)
	if err != nil {
		t.Fatal(err)
	}
	var tlsMu sync.Mutex
	var tlsConns []net.Conn
	dTLS, err := NewAnyTLSDialer("anytls://secret@127.0.0.1:443?serverName=anytls.test&cert="+certPath, &pipeDialer{
		dial: func(string, string) (net.Conn, error) {
			c, s := newBufferedPipe()
			tlsMu.Lock()
			tlsConns = append(tlsConns, c, s)
			tlsMu.Unlock()
			srvWG.Go(func() { tlsSrv.Serve(s) })
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tc, err := dTLS.Dial("tcp", "example.com:443")
	if err != nil {
		t.Fatalf("TLS Dial error = %v", err)
	}
	_, _ = io.WriteString(tc, "tls-any")
	got := make([]byte, 7)
	if _, err := io.ReadFull(tc, got); err != nil || string(got) != "tls-any" {
		t.Fatalf("TLS echo = %q, %v", got, err)
	}
	tc.Close()
	for ss := dTLS.(*AnyTLS).popIdleSession(); ss != nil; ss = dTLS.(*AnyTLS).popIdleSession() {
		ss.Close()
	}

	// Wrong-password client triggers fallback.
	dWrong, _ := NewAnyTLSDialer("anytls://wrongpass@127.0.0.1:443?skipVerify=true&synackTimeout=200ms", &pipeDialer{
		dial: func(string, string) (net.Conn, error) {
			c, s := newBufferedPipe()
			tlsMu.Lock()
			tlsConns = append(tlsConns, c, s)
			tlsMu.Unlock()
			srvWG.Go(func() { tlsSrv.Serve(s) })
			return c, nil
		},
	})
	wc, err := dWrong.Dial("tcp", "example.com:443")
	if err == nil {
		wc.Close()
	}
	tlsMu.Lock()
	for _, c := range tlsConns {
		_ = c.Close()
	}
	tlsMu.Unlock()
	srvWG.Wait()
	if !fbSaw.Load() {
		t.Fatal("fallback did not receive replayed auth bytes")
	}

	// 3. Idle pool expiry and maxIdleSessions eviction via synctest.
	synctest.Test(t, func(t *testing.T) {
		a, err := NewClearTextDialer("anytlsc://secret@127.0.0.1:443?idleSessionTimeout=1s", &pipeDialer{})
		if err != nil {
			t.Fatal(err)
		}
		cli := a.(*AnyTLS)

		// Evict oldest when exceeding maxIdleSessions (32).
		var sessions []*session
		for range maxIdleSessions + 2 {
			ss, _ := testSession(t)
			sessions = append(sessions, ss)
			cli.putIdleSession(ss)
		}
		if !channelClosed(sessions[0].done) || !channelClosed(sessions[1].done) {
			t.Fatal("oldest sessions beyond maxIdleSessions were not closed")
		}
		// Expire remaining via timer.
		synctest.Sleep(time.Second)
		if got := cli.popIdleSession(); got != nil {
			t.Fatal("expected expired idle sessions to be cleaned up")
		}
	})
}

type uotMockProxy struct {
	*testProxy
	pc net.PacketConn
}

func (u *uotMockProxy) DialUDP(network, addr string) (net.PacketConn, proxy.UDPDialer, error) {
	return u.pc, &u.dialer, nil
}
