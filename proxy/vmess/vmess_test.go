package vmess

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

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
func (c *memPipeConn) LocalAddr() net.Addr              { return memAddr("127.0.0.1:10086") }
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

func TestVMessHelpersAndChunks(t *testing.T) {
	// StrToUUID & User & AlterID & TimestampHash.
	u1, err := StrToUUID("b831381d-6324-4d53-ad4f-8cda48b30811")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := StrToUUID("b831381d63244d53ad4f8cda48b30811")
	if err != nil || u1 != u2 {
		t.Fatalf("StrToUUID mismatch: %x vs %x", u1, u2)
	}
	if s1, err := StrToUUID("alias"); err != nil || (s1[6]>>4) != 5 {
		t.Fatalf("UUIDv5 failed: %x, %v", s1, err)
	}
	for _, bad := range []string{"", strings.Repeat("a", 31), strings.Repeat("z", 32)} {
		if _, err := StrToUUID(bad); err == nil {
			t.Fatalf("StrToUUID(%q) succeeded, want error", bad)
		}
	}

	user := NewUser(u1)
	alts := user.GenAlterIDUsers(3)
	if len(alts) != 3 || alts[0].UUID == user.UUID || alts[0].CmdKey != user.CmdKey {
		t.Fatalf("GenAlterIDUsers unexpected: %+v", alts)
	}
	if len(TimestampHash(time.Unix(1700000000, 0))) != 16 {
		t.Fatal("TimestampHash length != 16")
	}

	// ParseAddr.
	if atyp, addr, port, err := ParseAddr("1.2.3.4:80"); err != nil || atyp != AtypIP4 || len(addr) != 4 || port != 80 {
		t.Fatalf("ParseAddr(ip4) = %v, %x, %d, %v", atyp, addr, port, err)
	}
	if atyp, addr, port, err := ParseAddr("[2001:db8::1]:443"); err != nil || atyp != AtypIP6 || len(addr) != 16 || port != 443 {
		t.Fatalf("ParseAddr(ip6) = %v, %x, %d, %v", atyp, addr, port, err)
	}
	if atyp, addr, port, err := ParseAddr("example.com:8443"); err != nil || atyp != AtypDomain || addr[0] != 11 || port != 8443 {
		t.Fatalf("ParseAddr(domain) = %v, %x, %d, %v", atyp, addr, port, err)
	}
	if _, _, _, err := ParseAddr("no-port"); err == nil {
		t.Fatal("ParseAddr accepted missing port")
	}
	if _, _, _, err := ParseAddr(strings.Repeat("a", 256) + ":80"); err == nil {
		t.Fatal("ParseAddr accepted >255 domain")
	}

	// ShakeSizeParser.
	nonce := []byte("0123456789abcdef")
	enc := NewShakeSizeParser(nonce)
	dec := NewShakeSizeParser(nonce)
	var sb [2]byte
	for _, want := range []uint16{0, 1, 1234, 16384} {
		enc.Encode(want, sb[:])
		got, err := dec.Decode(sb[:])
		if err != nil || got != want {
			t.Fatalf("ShakeSizeParser(%d) = %d, %v", want, got, err)
		}
	}

	// ChunkedWriter & ChunkedReader (>16KiB multi-chunk + 0 terminator).
	big := make([]byte, 20*1024+77)
	_, _ = io.ReadFull(crand.Reader, big)
	var chunkWire bytes.Buffer
	cw := ChunkedWriter(&chunkWire, NewShakeSizeParser(nonce))
	if n, err := cw.Write(big); err != nil || n != len(big) {
		t.Fatalf("ChunkedWriter = %d, %v", n, err)
	}
	// Append 0-length end chunk.
	endEnc := NewShakeSizeParser(nonce)
	var dummy [2]byte
	endEnc.Encode(uint16(chunkSize), dummy[:])
	endEnc.Encode(uint16(len(big)-chunkSize), dummy[:])
	chunkWire.Write(endEnc.Encode(0, dummy[:]))

	cr := ChunkedReader(&chunkWire, NewShakeSizeParser(nonce))
	var chunkOut bytes.Buffer
	buf := make([]byte, 1024)
	for {
		n, err := cr.Read(buf)
		if err != nil {
			t.Fatalf("ChunkedReader error = %v", err)
		}
		if n == 0 {
			break
		}
		chunkOut.Write(buf[:n])
	}
	if !bytes.Equal(chunkOut.Bytes(), big) {
		t.Fatalf("chunked mismatch (%d vs %d)", chunkOut.Len(), len(big))
	}

	// AEADWriter & AEADReader (AES-128-GCM + ChaCha20-Poly1305 + small read buf + tamper + EOF).
	key := make([]byte, 16)
	_, _ = io.ReadFull(crand.Reader, key)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	var aeadWire bytes.Buffer
	aw := AEADWriter(&aeadWire, gcm, nonce, NewShakeSizeParser(nonce))
	if n, err := aw.Write(big); err != nil || n != len(big) {
		t.Fatalf("AEADWriter = %d, %v", n, err)
	}
	// Append EOF marker (size <= Overhead()).
	eEnc := NewShakeSizeParser(nonce)
	eEnc.Encode(uint16(chunkSize), dummy[:])
	eEnc.Encode(uint16(len(big)-chunkSize+gcm.Overhead()), dummy[:]) // first chunk dataLen = chunkSize-Overhead
	// Instead, simply expect io.EOF at buffer end when no extra chunk, or test tampered tag:
	tampered := bytes.Clone(aeadWire.Bytes())
	tampered[len(tampered)-1] ^= 0xff

	ar := AEADReader(bytes.NewReader(aeadWire.Bytes()), gcm, nonce, NewShakeSizeParser(nonce))
	var aeadOut bytes.Buffer
	small := make([]byte, 113)
	for {
		n, err := ar.Read(small)
		if n > 0 {
			aeadOut.Write(small[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("AEADReader error = %v", err)
		}
	}
	if !bytes.Equal(aeadOut.Bytes(), big) {
		t.Fatalf("AEAD chunk mismatch (%d vs %d)", aeadOut.Len(), len(big))
	}

	arBad := AEADReader(bytes.NewReader(tampered), gcm, nonce, NewShakeSizeParser(nonce))
	if _, err := io.ReadAll(arBad); err == nil {
		t.Fatal("AEADReader accepted tampered chunk")
	}

	// ChaCha20-Poly1305 AEADWriter/Reader.
	ccKey := make([]byte, 32)
	_, _ = io.ReadFull(crand.Reader, ccKey)
	cc, _ := chacha20poly1305.New(ccKey)
	var ccWire bytes.Buffer
	if _, err := AEADWriter(&ccWire, cc, nonce, NewShakeSizeParser(nonce)).Write([]byte("chacha-chunk")); err != nil {
		t.Fatal(err)
	}
	ccOut, err := io.ReadAll(AEADReader(&ccWire, cc, nonce, NewShakeSizeParser(nonce)))
	if err != nil || string(ccOut) != "chacha-chunk" {
		t.Fatalf("ChaCha20-Poly1305 chunk = %q, %v", ccOut, err)
	}
}

func openTestVMessAEADRequest(cmdKey [16]byte, r io.Reader) ([]byte, error) {
	var authID [16]byte
	if _, err := io.ReadFull(r, authID[:]); err != nil {
		return nil, err
	}
	var encLen [18]byte
	if _, err := io.ReadFull(r, encLen[:]); err != nil {
		return nil, err
	}
	var connNonce [8]byte
	if _, err := io.ReadFull(r, connNonce[:]); err != nil {
		return nil, err
	}
	lenKey := kdf(cmdKey[:], kdfSaltConstVMessHeaderPayloadLengthAEADKey, string(authID[:]), string(connNonce[:]))[:16]
	lenIV := kdf(cmdKey[:], kdfSaltConstVMessHeaderPayloadLengthAEADIV, string(authID[:]), string(connNonce[:]))[:12]
	lenBlk, _ := aes.NewCipher(lenKey)
	lenAEAD, _ := cipher.NewGCM(lenBlk)
	lenBuf, err := lenAEAD.Open(nil, lenIV, encLen[:], authID[:])
	if err != nil {
		return nil, err
	}
	hdrLen := binary.BigEndian.Uint16(lenBuf)
	encHdr := make([]byte, int(hdrLen)+16)
	if _, err := io.ReadFull(r, encHdr); err != nil {
		return nil, err
	}
	hdrKey := kdf(cmdKey[:], kdfSaltConstVMessHeaderPayloadAEADKey, string(authID[:]), string(connNonce[:]))[:16]
	hdrIV := kdf(cmdKey[:], kdfSaltConstVMessHeaderPayloadAEADIV, string(authID[:]), string(connNonce[:]))[:12]
	hdrBlk, _ := aes.NewCipher(hdrKey)
	hdrAEAD, _ := cipher.NewGCM(hdrBlk)
	return hdrAEAD.Open(nil, hdrIV, encHdr, authID[:])
}

func sealTestVMessAEADRespHeader(key, iv [16]byte, header [4]byte) []byte {
	lenKey := kdf(key[:], kdfSaltConstAEADRespHeaderLenKey)[:16]
	lenIV := kdf(iv[:], kdfSaltConstAEADRespHeaderLenIV)[:12]
	lenBlk, _ := aes.NewCipher(lenKey)
	lenAEAD, _ := cipher.NewGCM(lenBlk)
	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(header)))
	encLen := lenAEAD.Seal(nil, lenIV, lenPlain[:], nil)

	pKey := kdf(key[:], kdfSaltConstAEADRespHeaderPayloadKey)[:16]
	pIV := kdf(iv[:], kdfSaltConstAEADRespHeaderPayloadIV)[:12]
	pBlk, _ := aes.NewCipher(pKey)
	pAEAD, _ := cipher.NewGCM(pBlk)
	encPayload := pAEAD.Seal(nil, pIV, header[:], nil)

	return append(encLen, encPayload...)
}

func runMockVMessServer(t *testing.T, user *User, aead bool, s net.Conn) {
	t.Helper()
	defer s.Close()

	var hdr []byte
	var err error
	if aead {
		hdr, err = openTestVMessAEADRequest(user.CmdKey, s)
		if err != nil {
			t.Errorf("openTestVMessAEADRequest error: %v", err)
			return
		}
	} else {
		var auth [16]byte
		if _, err := io.ReadFull(s, auth[:]); err != nil {
			t.Errorf("read legacy auth error: %v", err)
			return
		}
		var fixed [41]byte
		if _, err := io.ReadFull(s, fixed[:]); err != nil {
			t.Errorf("read legacy fixed header error: %v", err)
			return
		}
		now := time.Now().UTC()
		blk, _ := aes.NewCipher(user.CmdKey[:])
		var decStream cipher.Stream
		var headPrefix [41]byte
		for _, dt := range []time.Duration{0, -time.Second, time.Second} {
			st := cipher.NewCFBDecrypter(blk, TimestampHash(now.Add(dt)))
			st.XORKeyStream(headPrefix[:], fixed[:])
			if headPrefix[0] == 1 && headPrefix[36] == 0 && (headPrefix[37] == 1 || headPrefix[37] == 2) && (headPrefix[40] >= 1 && headPrefix[40] <= 3) {
				decStream = st
				break
			}
		}
		if decStream == nil {
			t.Errorf("failed to decrypt legacy header")
			return
		}
		sr := &cipher.StreamReader{S: decStream, R: s}
		var addrBytes []byte
		switch Atyp(headPrefix[40]) {
		case AtypIP4:
			addrBytes = make([]byte, 4)
		case AtypIP6:
			addrBytes = make([]byte, 16)
		case AtypDomain:
			var lb [1]byte
			if _, err := io.ReadFull(sr, lb[:]); err != nil {
				t.Errorf("read legacy domain len error: %v", err)
				return
			}
			addrBytes = make([]byte, 1+int(lb[0]))
			addrBytes[0] = lb[0]
			if _, err := io.ReadFull(sr, addrBytes[1:]); err != nil {
				t.Errorf("read legacy domain error: %v", err)
				return
			}
		}
		if Atyp(headPrefix[40]) != AtypDomain {
			if _, err := io.ReadFull(sr, addrBytes); err != nil {
				t.Errorf("read legacy ip error: %v", err)
				return
			}
		}
		paddingLen := int(headPrefix[35] >> 4)
		tail := make([]byte, paddingLen+4)
		if _, err := io.ReadFull(sr, tail); err != nil {
			t.Errorf("read legacy tail error: %v", err)
			return
		}
		hdr = append(append(append([]byte{}, headPrefix[:]...), addrBytes...), tail...)
		_ = hmac.New(md5.New, user.UUID[:])
	}

	// Verify FNV-1a checksum when AEAD (exact slice).
	if aead {
		f := fnv.New32a()
		f.Write(hdr[:len(hdr)-4])
		if !bytes.Equal(f.Sum(nil), hdr[len(hdr)-4:]) {
			t.Errorf("VMess header FNV-1a mismatch")
			return
		}
	}

	var reqBodyIV, reqBodyKey [16]byte
	copy(reqBodyIV[:], hdr[1:17])
	copy(reqBodyKey[:], hdr[17:33])
	respV := hdr[33]
	opt := hdr[34]
	sec := hdr[35] & 0x0f

	var respBodyIV, respBodyKey [16]byte
	if aead {
		bIV := sha256.Sum256(reqBodyIV[:])
		bKey := sha256.Sum256(reqBodyKey[:])
		copy(respBodyIV[:], bIV[:16])
		copy(respBodyKey[:], bKey[:16])
	} else {
		respBodyIV = md5.Sum(reqBodyIV[:])
		respBodyKey = md5.Sum(reqBodyKey[:])
	}

	// Build reader & writer matching client security/opt.
	var r io.Reader = s
	var w io.Writer = s
	if opt&OptChunkStream == OptChunkStream {
		switch sec {
		case SecurityNone:
			r = ChunkedReader(s, NewShakeSizeParser(reqBodyIV[:]))
			w = ChunkedWriter(s, NewShakeSizeParser(respBodyIV[:]))
		case SecurityAES128GCM:
			rBlk, _ := aes.NewCipher(reqBodyKey[:])
			rAEAD, _ := cipher.NewGCM(rBlk)
			r = AEADReader(s, rAEAD, reqBodyIV[:], NewShakeSizeParser(reqBodyIV[:]))

			wBlk, _ := aes.NewCipher(respBodyKey[:])
			wAEAD, _ := cipher.NewGCM(wBlk)
			w = AEADWriter(s, wAEAD, respBodyIV[:], NewShakeSizeParser(respBodyIV[:]))
		case SecurityChacha20Poly1305:
			derive := func(k [16]byte) cipher.AEAD {
				key := make([]byte, 32)
				t1 := md5.Sum(k[:])
				copy(key, t1[:])
				t2 := md5.Sum(key[:16])
				copy(key[16:], t2[:])
				a, _ := chacha20poly1305.New(key)
				return a
			}
			r = AEADReader(s, derive(reqBodyKey), reqBodyIV[:], NewShakeSizeParser(reqBodyIV[:]))
			w = AEADWriter(s, derive(respBodyKey), respBodyIV[:], NewShakeSizeParser(respBodyIV[:]))
		}
	}

	// Read 1 message, send response header, echo payload.
	buf := make([]byte, 1024)
	rn, err := r.Read(buf)
	if err != nil {
		return
	}

	respHdr := [4]byte{respV, 0, 0, 0}
	if aead {
		if _, err := s.Write(sealTestVMessAEADRespHeader(respBodyKey, respBodyIV, respHdr)); err != nil {
			return
		}
	} else {
		blk, _ := aes.NewCipher(respBodyKey[:])
		enc := make([]byte, 4)
		cipher.NewCFBEncrypter(blk, respBodyIV[:]).XORKeyStream(enc, respHdr[:])
		if _, err := s.Write(enc); err != nil {
			return
		}
	}
	_, _ = w.Write(buf[:rn])
}

func TestVMessConstructorsAndE2E(t *testing.T) {
	for _, bad := range []string{
		"://bad",
		"vmess://baduuid_31chars_123456789012345@127.0.0.1:10086",
		"vmess://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:10086?alterID=abc",
		"vmess://badsec:b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:10086",
	} {
		if _, err := NewVMess(bad, nil); err == nil {
			t.Fatalf("NewVMess(%q) succeeded, want error", bad)
		}
	}

	const uuidStr = "b831381d-6324-4d53-ad4f-8cda48b30811"
	uuid, _ := StrToUUID(uuidStr)
	user := NewUser(uuid)

	dEmpty, err := NewVMessDialer("vmess://"+uuidStr+"@", &mockDialer{addr: "FALLBACK"})
	if err != nil || dEmpty.Addr() != "FALLBACK" {
		t.Fatalf("empty addr = %v, %v", dEmpty, err)
	}
	if _, err := dEmpty.DialUDP("udp", "bad-no-port"); err == nil {
		t.Fatal("DialUDP succeeded on invalid target")
	}

	for _, tc := range []struct {
		name string
		url  string
		aead bool
		udp  bool
	}{
		{"aead aes-128-gcm", "vmess://aes-128-gcm:" + uuidStr + "@127.0.0.1:10086", true, false},
		{"aead chacha20-poly1305", "vmess://chacha20-poly1305:" + uuidStr + "@127.0.0.1:10086", true, false},
		{"aead none", "vmess://none:" + uuidStr + "@127.0.0.1:10086", true, false},
		{"aead zero", "vmess://zero:" + uuidStr + "@127.0.0.1:10086", true, false},
		{"aead default security udp", "vmess://" + uuidStr + "@127.0.0.1:10086", true, true},
		{"legacy alterID=4", "vmess://aes-128-gcm:" + uuidStr + "@127.0.0.1:10086?alterID=4", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wg sync.WaitGroup
			d, err := NewVMessDialer(tc.url, &mockDialer{
				addr: "PIPE",
				dial: func(string, string) (net.Conn, error) {
					c, s := newBufferedPipe()
					wg.Go(func() { runMockVMessServer(t, user, tc.aead, s) })
					return c, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if d.Addr() != "127.0.0.1:10086" {
				t.Fatalf("Addr() = %q", d.Addr())
			}

			msg := []byte("vmess-echo-" + tc.name)
			if tc.udp {
				pc, err := d.DialUDP("udp", "8.8.8.8:53")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pc.WriteTo(msg, nil); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 128)
				n, addr, err := pc.ReadFrom(buf)
				if err != nil || string(buf[:n]) != string(msg) || addr.String() != "8.8.8.8:53" {
					t.Fatalf("UDP echo = %q, %v, %v", buf[:n], addr, err)
				}
				pc.Close()
				wg.Wait()
				return
			}

			c, err := d.Dial("tcp", "example.com:443")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
				t.Fatalf("TCP echo = %q, %v", got, err)
			}
			c.Close()
			wg.Wait()
		})
	}

	// DecodeRespHeader error cases (bad respV and non-zero dynamic port).
	for _, tc := range []struct {
		name string
		hdr  [4]byte
	}{
		{"wrong respV", [4]byte{0xff, 0, 0, 0}},
		{"dynamic port unsupported", [4]byte{0x42, 0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := newBufferedPipe()
			defer c1.Close()
			defer c2.Close()
			vc := &Conn{
				Conn:     c1,
				aead:     true,
				reqRespV: 0x42,
			}
			_, _ = c2.Write(sealTestVMessAEADRespHeader(vc.respBodyKey, vc.respBodyIV, tc.hdr))
			if err := vc.DecodeRespHeader(); err == nil {
				t.Fatalf("DecodeRespHeader(%s) succeeded, want error", tc.name)
			}
		})
	}
}
