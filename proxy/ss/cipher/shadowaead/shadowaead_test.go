package shadowaead

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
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
}

func newMemPacketConn() *memPacketConn {
	return &memPacketConn{in: make(chan memPacket, 8), out: make(chan memPacket, 8)}
}

func (m *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-m.in
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, pkt.data), pkt.addr, nil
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
func (m *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestCipherConstructors(t *testing.T) {
	for _, ks := range []int{16, 24, 32} {
		c, err := AESGCM(make([]byte, ks))
		if err != nil {
			t.Fatalf("AESGCM(%d) error = %v", ks, err)
		}
		if c.KeySize() != ks || c.SaltSize() < 16 {
			t.Fatalf("AESGCM(%d) KeySize=%d SaltSize=%d", ks, c.KeySize(), c.SaltSize())
		}
	}
	if _, err := AESGCM(make([]byte, 15)); !errors.As(err, new(aes.KeySizeError)) {
		t.Fatalf("AESGCM(15) = %v, want aes.KeySizeError", err)
	}

	for name, fn := range map[string]func([]byte) (Cipher, error){
		"chacha20":  Chacha20Poly1305,
		"xchacha20": XChacha20Poly1305,
	} {
		c, err := fn(make([]byte, 32))
		if err != nil || c.KeySize() != 32 || c.SaltSize() != 32 {
			t.Fatalf("%s(32) = %v, %v", name, c, err)
		}
		var kse KeySizeError
		if _, err := fn(make([]byte, 16)); !errors.As(err, &kse) || kse.Error() == "" {
			t.Fatalf("%s(16) = %v, want KeySizeError", name, err)
		}
	}
}

func TestStreamConnAndWriterReader(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func([]byte) (Cipher, error)
		ks   int
	}{
		{"aes-128-gcm", AESGCM, 16},
		{"aes-256-gcm", AESGCM, 32},
		{"chacha20-poly1305", Chacha20Poly1305, 32},
		{"xchacha20-poly1305", XChacha20Poly1305, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.ks)
			_, _ = io.ReadFull(rand.Reader, key)
			ciph, err := tc.make(key)
			if err != nil {
				t.Fatal(err)
			}

			c1, c2 := net.Pipe()
			sc1 := NewConn(c1, ciph)
			sc2 := NewConn(c2, ciph)
			defer sc1.Close()
			defer sc2.Close()

			// Payload larger than maxPayload (0x3FFF = 16383) to exercise multi-chunk framing.
			payload := make([]byte, 40*1024+123)
			_, _ = io.ReadFull(rand.Reader, payload)

			errCh := make(chan error, 1)
			go func() {
				_, err := sc1.Write(payload)
				sc1.Close()
				errCh <- err
			}()

			// Read using small 7-byte chunks to cover reader internal buffering.
			var got bytes.Buffer
			buf := make([]byte, 7)
			for {
				n, err := sc2.Read(buf)
				if n > 0 {
					got.Write(buf[:n])
				}
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("Read error = %v", err)
				}
			}
			if err := <-errCh; err != nil {
				t.Fatalf("Write error = %v", err)
			}
			if !bytes.Equal(got.Bytes(), payload) {
				t.Fatalf("payload mismatch: got %d bytes, want %d", got.Len(), len(payload))
			}
		})
	}

	// Tampered ciphertext rejected by NewReader.
	ciph, _ := AESGCM(make([]byte, 16))
	salt := make([]byte, ciph.SaltSize())
	enc, _ := ciph.Encrypter(salt)
	dec, _ := ciph.Decrypter(salt)

	var wire bytes.Buffer
	if _, err := NewWriter(&wire, enc).Write([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	corrupt := wire.Bytes()
	corrupt[len(corrupt)-1] ^= 0xff
	if _, err := io.ReadAll(NewReader(bytes.NewReader(corrupt), dec)); err == nil {
		t.Fatal("NewReader accepted tampered ciphertext")
	}
}

func TestPackUnpackAndPacketConn(t *testing.T) {
	ciph, err := AESGCM(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}

	dst := make([]byte, 256)
	for _, pt := range [][]byte{nil, []byte("hello-udp")} {
		pkt, err := Pack(dst, pt, ciph)
		if err != nil {
			t.Fatalf("Pack(%q) error = %v", pt, err)
		}
		out := make([]byte, 256)
		got, err := Unpack(out, pkt, ciph)
		if err != nil {
			t.Fatalf("Unpack(%q) error = %v", pt, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("Unpack = %q, want %q", got, pt)
		}
	}

	// Error paths for Pack & Unpack.
	if _, err := Pack(make([]byte, ciph.SaltSize()), []byte("too-long"), ciph); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Pack short dst = %v, want ErrShortBuffer", err)
	}
	if _, err := Unpack(make([]byte, 64), []byte{1, 2}, ciph); !errors.Is(err, ErrShortPacket) {
		t.Fatalf("Unpack < saltSize = %v, want ErrShortPacket", err)
	}
	if _, err := Unpack(make([]byte, 64), make([]byte, ciph.SaltSize()+1), ciph); !errors.Is(err, ErrShortPacket) {
		t.Fatalf("Unpack < salt+overhead = %v, want ErrShortPacket", err)
	}
	pkt, _ := Pack(make([]byte, 128), []byte("hello"), ciph)
	if _, err := Unpack(make([]byte, 2), pkt, ciph); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Unpack short dst = %v, want ErrShortBuffer", err)
	}
	pkt[len(pkt)-1] ^= 0xff
	if _, err := Unpack(make([]byte, 64), pkt, ciph); err == nil {
		t.Fatal("Unpack accepted tampered packet")
	}

	// NewPacketConn round-trip over memPacketConn.
	rawA := newMemPacketConn()
	rawB := newMemPacketConn()
	defer rawA.Close()
	defer rawB.Close()

	pcA := NewPacketConn(rawA, ciph)
	pcB := NewPacketConn(rawB, ciph)
	peerAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}

	if n, err := pcA.WriteTo([]byte("aead-dgram"), peerAddr); err != nil || n != 10 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	wirePkt := <-rawA.out
	rawB.in <- wirePkt

	buf := make([]byte, 128)
	n, gotAddr, err := pcB.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "aead-dgram" || gotAddr != peerAddr {
		t.Fatalf("ReadFrom = %q, %v, %v", buf[:n], gotAddr, err)
	}
}
