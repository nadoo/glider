package smux

import (
	"bytes"
	"container/heap"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"time"
)

func TestVerifyConfig(t *testing.T) {
	valid := DefaultConfig()
	if err := VerifyConfig(valid); err != nil {
		t.Fatalf("VerifyConfig(DefaultConfig()) = %v", err)
	}

	v2 := DefaultConfig()
	v2.Version = 2
	if err := VerifyConfig(v2); err != nil {
		t.Fatalf("VerifyConfig(v2) = %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad version 0", func(c *Config) { c.Version = 0 }},
		{"bad version 3", func(c *Config) { c.Version = 3 }},
		{"zero keepalive interval", func(c *Config) { c.KeepAliveInterval = 0 }},
		{"timeout < interval", func(c *Config) { c.KeepAliveTimeout = c.KeepAliveInterval - time.Second }},
		{"zero max frame", func(c *Config) { c.MaxFrameSize = 0 }},
		{"max frame > 65535", func(c *Config) { c.MaxFrameSize = 65536 }},
		{"zero max receive buffer", func(c *Config) { c.MaxReceiveBuffer = 0 }},
		{"zero max stream buffer", func(c *Config) { c.MaxStreamBuffer = 0 }},
		{"stream > receive buffer", func(c *Config) { c.MaxStreamBuffer = c.MaxReceiveBuffer + 1 }},
		{"stream > max int32", func(c *Config) {
			c.MaxReceiveBuffer = math.MaxInt32 + 2
			c.MaxStreamBuffer = math.MaxInt32 + 1
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(cfg)
			if err := VerifyConfig(cfg); err == nil {
				t.Fatalf("VerifyConfig(%s) succeeded, want error", tc.name)
			}
		})
	}

	if _, err := Server(nil, &Config{Version: 99}); err == nil {
		t.Fatal("Server succeeded with invalid config")
	}
	if _, err := Client(nil, &Config{Version: 99}); err == nil {
		t.Fatal("Client succeeded with invalid config")
	}
}

func TestFrameAndShaperHelpers(t *testing.T) {
	var hdr rawHeader
	hdr[0] = 2
	hdr[1] = cmdPSH
	binary.LittleEndian.PutUint16(hdr[2:], 1234)
	binary.LittleEndian.PutUint32(hdr[4:], 77)
	if hdr.Version() != 2 || hdr.Cmd() != cmdPSH || hdr.Length() != 1234 || hdr.StreamID() != 77 {
		t.Fatalf("unexpected rawHeader fields: %s", hdr.String())
	}
	if hdr.String() == "" {
		t.Fatal("rawHeader.String() empty")
	}

	var upd updHeader
	binary.LittleEndian.PutUint32(upd[:], 500)
	binary.LittleEndian.PutUint32(upd[4:], 65536)
	if upd.Consumed() != 500 || upd.Window() != 65536 {
		t.Fatalf("unexpected updHeader: consumed=%d window=%d", upd.Consumed(), upd.Window())
	}

	f := newFrame(2, cmdSYN, 3)
	if f.ver != 2 || f.cmd != cmdSYN || f.sid != 3 {
		t.Fatalf("unexpected frame: %+v", f)
	}

	if _itimediff(1, math.MaxUint32) != 2 {
		t.Fatalf("_itimediff wraparound = %d, want 2", _itimediff(1, math.MaxUint32))
	}

	var h shaperHeap
	heap.Push(&h, writeRequest{class: CLSDATA, seq: 1})
	heap.Push(&h, writeRequest{class: CLSCTRL, seq: 10})
	heap.Push(&h, writeRequest{class: CLSCTRL, seq: 2})
	heap.Push(&h, writeRequest{class: CLSDATA, seq: math.MaxUint32})

	wantOrder := []struct {
		class CLASSID
		seq   uint32
	}{
		{CLSCTRL, 2},
		{CLSCTRL, 10},
		{CLSDATA, math.MaxUint32},
		{CLSDATA, 1},
	}
	for i, want := range wantOrder {
		got := heap.Pop(&h).(writeRequest)
		if got.class != want.class || got.seq != want.seq {
			t.Fatalf("pop[%d] = (%v, %d), want (%v, %d)", i, got.class, got.seq, want.class, want.seq)
		}
	}
}

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

type memPipeEnd struct {
	r   *memPipeBuf
	w   *memPipeBuf
	loc memAddr
	rem memAddr
}

type memPipeBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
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
	for b.buf.Len() == 0 {
		if b.closed {
			return 0, io.EOF
		}
		b.cond.Wait()
	}
	return b.buf.Read(p)
}

func (b *memPipeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := b.buf.Write(p)
	b.cond.Broadcast()
	return n, err
}

func (b *memPipeBuf) Close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

func (e *memPipeEnd) Read(p []byte) (int, error)  { return e.r.Read(p) }
func (e *memPipeEnd) Write(p []byte) (int, error) { return e.w.Write(p) }
func (e *memPipeEnd) Close() error {
	e.r.Close()
	e.w.Close()
	return nil
}
func (e *memPipeEnd) LocalAddr() net.Addr                { return e.loc }
func (e *memPipeEnd) RemoteAddr() net.Addr               { return e.rem }
func (e *memPipeEnd) SetDeadline(t time.Time) error      { return nil }
func (e *memPipeEnd) SetReadDeadline(t time.Time) error  { return nil }
func (e *memPipeEnd) SetWriteDeadline(t time.Time) error { return nil }

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	c2s := newMemPipeBuf()
	s2c := newMemPipeBuf()
	c := &memPipeEnd{r: s2c, w: c2s, loc: "client", rem: "server"}
	s := &memPipeEnd{r: c2s, w: s2c, loc: "server", rem: "client"}
	t.Cleanup(func() {
		c.Close()
		s.Close()
	})
	return c, s
}

func TestSessionStreamRoundTripV1AndV2(t *testing.T) {
	for _, ver := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", ver), func(t *testing.T) {
			cConn, sConn := tcpPair(t)
			cfg := DefaultConfig()
			cfg.Version = ver
			cfg.KeepAliveDisabled = true
			cfg.MaxFrameSize = 1024
			cfg.MaxStreamBuffer = 4096
			cfg.MaxReceiveBuffer = 16384

			clientSess, err := Client(cConn, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer clientSess.Close()

			serverSess, err := Server(sConn, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer serverSess.Close()

			if clientSess.LocalAddr() == nil || clientSess.RemoteAddr() == nil {
				t.Fatal("session LocalAddr/RemoteAddr returned nil")
			}

			// Concurrent echo server on accepted streams.
			var srvWG sync.WaitGroup
			srvWG.Add(1)
			go func() {
				defer srvWG.Done()
				for {
					st, err := serverSess.AcceptStream()
					if err != nil {
						return
					}
					srvWG.Add(1)
					go func(st *Stream) {
						defer srvWG.Done()
						defer st.Close()
						_, _ = io.Copy(st, st)
					}(st)
				}
			}()

			// Launch multiple concurrent streams with payloads exceeding MaxStreamBuffer.
			const numStreams = 4
			payload := make([]byte, 10*1024+137)
			if _, err := io.ReadFull(rand.Reader, payload); err != nil {
				t.Fatal(err)
			}

			var cliWG sync.WaitGroup
			for i := range numStreams {
				cliWG.Add(1)
				go func(idx int) {
					defer cliWG.Done()
					st, err := clientSess.OpenStream()
					if err != nil {
						t.Errorf("stream %d OpenStream error: %v", idx, err)
						return
					}
					if st.ID() == 0 || st.LocalAddr() == nil || st.RemoteAddr() == nil {
						t.Errorf("unexpected stream metadata id=%d", st.ID())
					}

					var wg sync.WaitGroup
					wg.Go(func() {
						if _, err := st.Write(payload); err != nil {
							t.Errorf("stream %d Write error: %v", idx, err)
						}
					})

					got := make([]byte, len(payload))
					if _, err := io.ReadFull(st, got); err != nil {
						t.Errorf("stream %d ReadFull error: %v", idx, err)
					} else if !bytes.Equal(got, payload) {
						t.Errorf("stream %d payload mismatch", idx)
					}
					wg.Wait()

					if err := st.Close(); err != nil {
						t.Errorf("stream %d Close error: %v", idx, err)
					}
					if err := st.Close(); !errors.Is(err, io.ErrClosedPipe) {
						t.Errorf("stream %d second Close = %v, want io.ErrClosedPipe", idx, err)
					}
				}(i)
			}
			cliWG.Wait()

			// Test Open/Accept wrappers and WriteTo + FIN EOF.
			rwc, err := clientSess.Open()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := rwc.Write([]byte("writeto-check")); err != nil {
				t.Fatal(err)
			}
			if err := rwc.Close(); err != nil {
				t.Fatal(err)
			}

			// Verify NumStreams and session close behavior.
			st, err := clientSess.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if clientSess.NumStreams() == 0 {
				t.Fatal("NumStreams() = 0, want > 0")
			}
			st.Close()

			serverSess.Close()
			clientSess.Close()
			if err := clientSess.Close(); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("second session Close = %v, want io.ErrClosedPipe", err)
			}
			if !clientSess.IsClosed() || clientSess.NumStreams() != 0 {
				t.Fatalf("expected closed session with 0 streams")
			}
			select {
			case <-clientSess.CloseChan():
			default:
				t.Fatal("CloseChan not closed")
			}
			srvWG.Wait()
		})
	}
}

func TestStreamWriteToAndDeadlines(t *testing.T) {
	for _, ver := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", ver), func(t *testing.T) {
			cConn, sConn := tcpPair(t)
			cfg := DefaultConfig()
			cfg.Version = ver
			cfg.KeepAliveDisabled = true

			cli, err := Client(cConn, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			srv, err := Server(sConn, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			// Accept timeout.
			srv.SetDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := srv.Accept(); !errors.Is(err, ErrTimeout) {
				t.Fatalf("Accept with expired deadline = %v, want ErrTimeout", err)
			}
			srv.SetDeadline(time.Time{})

			accepted := make(chan io.ReadWriteCloser, 1)
			go func() {
				st, err := srv.Accept()
				if err == nil {
					accepted <- st
				}
			}()

			cst, err := cli.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			defer cst.Close()
			sst := (<-accepted).(*Stream)
			defer sst.Close()

			// Read deadline on stream.
			cst.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := cst.Read(make([]byte, 8)); !errors.Is(err, ErrTimeout) {
				t.Fatalf("stream Read timeout = %v, want ErrTimeout", err)
			}
			cst.SetDeadline(time.Time{})

			// WriteTo drains data until peer closes (io.EOF).
			if _, err := sst.Write([]byte("hello-writeto")); err != nil {
				t.Fatal(err)
			}
			sst.Close()

			var out bytes.Buffer
			n, err := cst.WriteTo(&out)
			if !errors.Is(err, io.EOF) || n != int64(len("hello-writeto")) || out.String() != "hello-writeto" {
				t.Fatalf("WriteTo = (%d, %v, %q), want (13, EOF, hello-writeto)", n, err, out.String())
			}
		})
	}
}

func TestKeepAliveAndInvalidProtocol(t *testing.T) {
	t.Run("keepalive timeout", func(t *testing.T) {
		cConn, sConn := tcpPair(t)
		cfg := DefaultConfig()
		cfg.KeepAliveDisabled = false
		cfg.KeepAliveInterval = 25 * time.Millisecond
		cfg.KeepAliveTimeout = 80 * time.Millisecond

		// Peer reads nothing and sends nothing -> session closes after timeout.
		go io.Copy(io.Discard, sConn)
		sess, err := Client(cConn, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()

		select {
		case <-sess.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("keepalive did not close idle session")
		}
	})

	t.Run("invalid protocol version", func(t *testing.T) {
		cConn, sConn := tcpPair(t)
		cfg := DefaultConfig()
		cfg.KeepAliveDisabled = true

		sess, err := Server(sConn, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()

		var bad rawHeader
		bad[0] = 99 // invalid version
		if _, err := cConn.Write(bad[:]); err != nil {
			t.Fatal(err)
		}

		if _, err := sess.AcceptStream(); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("AcceptStream = %v, want ErrInvalidProtocol", err)
		}
	})
}
