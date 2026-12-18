package shadowstream

import (
	"bytes"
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

func TestStreamCiphersAndConn(t *testing.T) {
	tests := []struct {
		name string
		make func([]byte) (Cipher, error)
		ks   int
	}{
		{"aes-128-ctr", AESCTR, 16},
		{"aes-256-ctr", AESCTR, 32},
		{"aes-128-cfb", AESCFB, 16},
		{"chacha20-ietf", Chacha20IETF, 32},
		{"xchacha20", Xchacha20, 32},
		{"chacha20", ChaCha20, 32},
		{"rc4-md5", RC4MD5, 16},
	}

	for _, tc := range tests {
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

			payload := make([]byte, 40*1024+77)
			_, _ = io.ReadFull(rand.Reader, payload)

			errCh := make(chan error, 1)
			go func() {
				_, err := sc1.Write(payload)
				sc1.Close()
				errCh <- err
			}()

			got, err := io.ReadAll(sc2)
			if err != nil {
				t.Fatalf("ReadAll error = %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("Write error = %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch (got=%d want=%d)", len(got), len(payload))
			}
		})
	}

	// KeySizeError checks.
	for _, fn := range []func([]byte) (Cipher, error){AESCTR, AESCFB, Chacha20IETF, Xchacha20, ChaCha20} {
		if _, err := fn(make([]byte, 7)); err == nil {
			t.Fatal("expected key size error")
		}
	}
	if s := KeySizeError(32).Error(); s == "" {
		t.Fatal("KeySizeError.Error() empty")
	}
}

func TestStreamPackUnpackAndPacketConn(t *testing.T) {
	ciph, err := AESCTR(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}

	pkt, err := Pack(make([]byte, 128), []byte("stream-udp"), ciph)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unpack(make([]byte, 128), pkt, ciph)
	if err != nil || string(got) != "stream-udp" {
		t.Fatalf("Unpack = %q, %v", got, err)
	}

	if _, err := Pack(make([]byte, 4), []byte("too-long"), ciph); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Pack short dst = %v, want ErrShortBuffer", err)
	}
	if _, err := Unpack(make([]byte, 64), []byte{1, 2}, ciph); !errors.Is(err, ErrShortPacket) {
		t.Fatalf("Unpack short pkt = %v, want ErrShortPacket", err)
	}
	if _, err := Unpack(make([]byte, 2), pkt, ciph); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Unpack short dst = %v, want ErrShortBuffer", err)
	}

	rawA := newMemPacketConn()
	rawB := newMemPacketConn()
	defer rawA.Close()
	defer rawB.Close()

	pcA := NewPacketConn(rawA, ciph)
	pcB := NewPacketConn(rawB, ciph)
	peerAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7777}
	if n, err := pcA.WriteTo([]byte("stream-dgram"), peerAddr); err != nil || n != 12 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	rawB.in <- <-rawA.out

	buf := make([]byte, 128)
	n, gotAddr, err := pcB.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "stream-dgram" || gotAddr != peerAddr {
		t.Fatalf("ReadFrom = %q, %v, %v", buf[:n], gotAddr, err)
	}
}
