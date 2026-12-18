package anytls

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nadoo/glider/proxy"
)

func testSession(t *testing.T) (*session, net.Conn) {
	t.Helper()
	conn, peer := net.Pipe()
	s := newSession(conn)
	t.Cleanup(func() {
		s.Close()
		peer.Close()
	})
	return s, peer
}

func testStream(s *session, id uint32) *stream {
	st := newStream(id, s)
	s.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()
	return st
}

func readResult(st *stream) <-chan error {
	result := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 1))
		result <- err
	}()
	return result
}

func writeResult(st *stream, p []byte) <-chan error {
	result := make(chan error, 1)
	go func() {
		_, err := st.Write(p)
		result <- err
	}()
	return result
}

func TestStreamReadDeadlineIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := testSession(t)
		first, second := testStream(s, 1), testStream(s, 2)
		s.start()
		result := readResult(first)
		synctest.Wait()
		first.SetReadDeadline(time.Now().Add(time.Second))
		synctest.Sleep(time.Second)
		if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read error = %v, want deadline exceeded", err)
		}
		if channelClosed(s.done) {
			t.Fatal("stream deadline closed the shared session")
		}
		// Both another stream and the timed-out stream must remain usable.
		first.SetReadDeadline(time.Time{})
		for _, st := range []*stream{second, first} {
			if _, err := writeFrame(peer, frame{command: cmdPSH, streamID: st.id, data: []byte("ok")}); err != nil {
				t.Fatal(err)
			}
			var buf [2]byte
			if _, err := io.ReadFull(st, buf[:]); err != nil || string(buf[:]) != "ok" {
				t.Fatalf("stream %d read = %q, %v", st.id, buf, err)
			}
		}
	})
}

func TestStreamPendingReadDeadlineChanges(t *testing.T) {
	for _, clear := range []bool{false, true} {
		name := "extend"
		if clear {
			name = "clear"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, _ := testSession(t)
				st := testStream(s, 1)
				st.SetReadDeadline(time.Now().Add(time.Second))
				result := readResult(st)
				synctest.Wait()
				deadline := time.Now().Add(2 * time.Second)
				if clear {
					deadline = time.Time{}
				}
				st.SetReadDeadline(deadline)
				synctest.Sleep(time.Second)
				select {
				case err := <-result:
					t.Fatalf("old deadline interrupted Read: %v", err)
				default:
				}
				st.push([]byte("x"))
				if err := <-result; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestStreamWriteDeadlineIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := testSession(t)
		first, second := testStream(s, 1), testStream(s, 2)
		payload := []byte("first")
		type outcome struct {
			n   int
			err error
		}
		firstResult := make(chan outcome, 1)
		go func() {
			n, err := first.Write(payload)
			firstResult <- outcome{n, err}
		}()
		synctest.Wait() // The shared transport is blocked in Write.
		first.SetWriteDeadline(time.Now().Add(time.Second))
		synctest.Sleep(time.Second)
		if got := <-firstResult; got.n != len(payload) || !errors.Is(got.err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write = %d, %v; want %d, deadline exceeded", got.n, got.err, len(payload))
		}
		copy(payload, "reuse") // A timed-out caller may immediately reuse its buffer.
		first.SetWriteDeadline(time.Time{})
		result := writeResult(second, []byte("second"))
		synctest.Wait()
		first.Close() // Must return without waiting for the stalled transport.
		for _, want := range []struct {
			command byte
			id      uint32
			data    string
		}{{cmdPSH, 1, "first"}, {cmdPSH, 2, "second"}, {cmdFIN, 1, ""}} {
			f, err := readFrame(peer)
			if err != nil {
				t.Fatal(err)
			}
			if f.command != want.command || f.streamID != want.id || string(f.data) != want.data {
				t.Fatalf("frame = %+v, want command=%d id=%d data=%q", f, want.command, want.id, want.data)
			}
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if channelClosed(s.done) {
			t.Fatal("stream deadline closed the shared session")
		}
	})
}

func TestStreamSetDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testSession(t)
		st := testStream(s, 1)
		st.SetDeadline(time.Now().Add(-time.Second))
		if _, err := st.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read error = %v, want deadline exceeded", err)
		}
		if _, err := st.Write([]byte("expired")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write error = %v, want deadline exceeded", err)
		}
		st.SetDeadline(time.Time{})
		st.push([]byte("x"))
		if _, err := st.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		st.Close()
		if err := st.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("SetDeadline on closed stream = %v", err)
		}
	})
}

func TestSessionCloseUnblocksIO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testSession(t)
		st := testStream(s, 1)
		read, write := readResult(st), writeResult(st, []byte("blocked"))
		synctest.Wait()
		s.Close()
		if err := <-read; err == nil {
			t.Fatal("Read succeeded after session close")
		}
		if err := <-write; err == nil {
			t.Fatal("Write succeeded after session close")
		}
	})
}

func TestStreamQueuedWriteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := testSession(t)
		first, second, third := testStream(s, 1), testStream(s, 2), testStream(s, 3)
		firstResult := writeResult(first, []byte("first"))
		synctest.Wait()
		second.SetWriteDeadline(time.Now().Add(time.Second))
		secondResult := make(chan error, 1)
		go func() {
			n, err := second.Write([]byte("expired"))
			if n != 0 {
				t.Errorf("queued Write accepted %d bytes, want 0", n)
			}
			secondResult <- err
		}()
		synctest.Sleep(time.Second)
		if err := <-secondResult; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("queued Write error = %v", err)
		}
		thirdResult := writeResult(third, []byte("third"))
		for _, wantID := range []uint32{1, 3} {
			f, err := readFrame(peer)
			if err != nil || f.streamID != wantID {
				t.Fatalf("frame stream = %d, error = %v, want %d", f.streamID, err, wantID)
			}
		}
		if err := <-firstResult; err != nil {
			t.Fatal(err)
		}
		if err := <-thirdResult; err != nil {
			t.Fatal(err)
		}
	})
}

func TestStreamCloseUnblocksIO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testSession(t)
		st := testStream(s, 1)
		read, write := readResult(st), writeResult(st, []byte("blocked"))
		synctest.Wait()
		st.Close()
		if err := <-read; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read error = %v, want closed", err)
		}
		if err := <-write; !errors.Is(err, errStreamClosed) {
			t.Fatalf("Write error = %v, want closed", err)
		}
		st.Close() // Idempotent, even while FIN is still pending.
		if s.getStream(st.id) != nil {
			t.Fatal("closed stream still registered")
		}
	})
}

func TestStreamCloseUnblocksPush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testSession(t)
		st := testStream(s, 1)
		for range cap(st.in) {
			st.push([]byte("x"))
		}
		done := make(chan struct{})
		go func() {
			st.push([]byte("blocked"))
			close(done)
		}()
		synctest.Wait()
		st.Close()
		<-done
		st.push([]byte("ignored"))
	})
}

func TestStreamFINDrainsBufferedData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testSession(t)
		st := testStream(s, 1)
		st.push([]byte("first"))
		st.push([]byte("second"))
		st.closeRead()
		data, err := io.ReadAll(st)
		if err != nil || string(data) != "firstsecond" {
			t.Fatalf("ReadAll = %q, %v", data, err)
		}
	})
}

func TestSessionStreamCloseIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := testSession(t)
		server := newSession(peer)
		t.Cleanup(func() { server.Close() })
		server.settingsSeen = true
		client.start()
		server.start()
		first, err := client.openStream()
		if err != nil {
			t.Fatal(err)
		}
		remoteFirst, err := server.acceptStream()
		if err != nil {
			t.Fatal(err)
		}
		second, err := client.openStream()
		if err != nil {
			t.Fatal(err)
		}
		remoteSecond, err := server.acceptStream()
		if err != nil {
			t.Fatal(err)
		}
		result := readResult(first)
		synctest.Wait()
		remoteFirst.Close()
		if err := <-result; !errors.Is(err, io.EOF) {
			t.Fatalf("peer FIN read error = %v, want EOF", err)
		}
		written := writeResult(second, []byte("still connected"))
		buf := make([]byte, len("still connected"))
		if _, err := io.ReadFull(remoteSecond, buf); err != nil || string(buf) != "still connected" {
			t.Fatalf("second stream read = %q, %v", buf, err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		if channelClosed(client.done) || channelClosed(server.done) {
			t.Fatal("closing one stream closed a session")
		}
	})
}

func TestClientCloseFIN(t *testing.T) {
	for _, mode := range []string{"tcp", "udp", "stalled"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, peer := testSession(t)
				st := testStream(s, 1)
				var closer io.Closer = &clientConn{stream: st}
				if mode == "udp" {
					closer = &clientPacketConn{PacketConn: newUOTPacketConn(st, nil), stream: st}
				}
				result := make(chan error, 1)
				go func() { result <- closer.Close() }()
				synctest.Wait()
				select {
				case err := <-result:
					t.Fatalf("Close returned before FIN could be written: %v", err)
				default:
				}
				if mode == "stalled" {
					synctest.Sleep(clientFINTimeout)
				} else {
					f, err := readFrame(peer)
					if err != nil || f.command != cmdFIN || f.streamID != st.id {
						t.Fatalf("read FIN = %+v, %v", f, err)
					}
				}
				if err := <-result; err != nil {
					t.Fatal(err)
				}
				if !channelClosed(s.done) {
					t.Fatal("client Close left session open")
				}
			})
		})
	}
}

func TestStreamTransportWriteErrorCountsPayload(t *testing.T) {
	for _, tt := range []struct {
		name            string
		wireBytes, want int
	}{
		{"closed", 0, 0},
		{"partial header", 3, 0},
		{"partial payload", 9, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, peer := testSession(t)
			st := testStream(s, 1)
			var peerDone chan error
			if tt.wireBytes == 0 {
				peer.Close()
			} else {
				peerDone = make(chan error, 1)
				go func() {
					_, err := io.CopyN(io.Discard, peer, int64(tt.wireBytes))
					peer.Close()
					peerDone <- err
				}()
			}
			n, err := st.Write([]byte("data"))
			if n != tt.want || err == nil {
				t.Fatalf("Write = %d, %v; want %d and a transport error", n, err, tt.want)
			}
			if peerDone != nil {
				if err := <-peerDone; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestStreamReadPeerEOFDrainsAndReturnsEOF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := testSession(t)
		st := testStream(s, 1)
		s.start()

		if _, err := writeFrame(peer, frame{command: cmdPSH, streamID: st.id, data: []byte("hello")}); err != nil {
			t.Fatal(err)
		}
		peer.Close()

		data, err := io.ReadAll(st)
		if err != nil || string(data) != "hello" {
			t.Fatalf("ReadAll = %q, %v; want %q, nil", data, err, "hello")
		}
	})
}

func TestStreamReadTransportErrorNotMaskedByClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := testSession(t)
		st := testStream(s, 1)
		s.start()

		if _, err := peer.Write([]byte{cmdPSH, 0, 0}); err != nil {
			t.Fatal(err)
		}
		peer.Close()

		_, err := st.Read(make([]byte, 1))
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("Read error = %v, want non-EOF transport error", err)
		}
	})
}

func TestSYNACKDeliveredBeforeWait(t *testing.T) {
	for _, wantErr := range []bool{false, true} {
		name := "ok"
		if wantErr {
			name = "error"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, peer := testSession(t)
				server := newSession(peer)
				t.Cleanup(func() { server.Close() })
				server.settingsSeen = true
				client.start()
				server.start()

				st, err := client.openStream()
				if err != nil {
					t.Fatal(err)
				}
				remote, err := server.acceptStream()
				if err != nil {
					t.Fatal(err)
				}

				var payload []byte
				if wantErr {
					payload = []byte("dial tcp: connection refused")
				}
				if err := server.writeFrame(frame{command: cmdSYNACK, streamID: remote.id, data: payload}); err != nil {
					t.Fatal(err)
				}
				remote.Close()
				synctest.Wait()

				err = st.waitSYNACK(time.Second)
				if wantErr {
					if !isTargetDialError(err) {
						t.Fatalf("waitSYNACK error = %v, want targetDialError", err)
					}
				} else if err != nil {
					t.Fatalf("waitSYNACK error = %v, want nil", err)
				}
			})
		})
	}
}

func TestSessionCloseBeforeWaitSYNACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := testSession(t)
		go io.Copy(io.Discard, peer)

		st, err := client.openStream()
		if err != nil {
			t.Fatal(err)
		}
		client.Close()

		if err := st.waitSYNACK(time.Second); err == nil {
			t.Fatal("waitSYNACK succeeded after session close")
		}
	})
}

func TestPSHResolvesWaitSYNACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := testSession(t)
		client.start()

		done := make(chan error, 1)
		go func() {
			f, err := readFrame(peer)
			if err != nil {
				done <- err
				return
			}
			if f.command != cmdSYN {
				done <- errors.New("expected cmdSYN")
				return
			}
			_, err = writeFrame(peer, frame{command: cmdPSH, streamID: f.streamID, data: []byte("hi")})
			done <- err
		}()

		st, err := client.openStream()
		if err != nil {
			t.Fatal(err)
		}
		if err := st.waitSYNACK(time.Second); err != nil {
			t.Fatalf("waitSYNACK error = %v, want nil", err)
		}
		var buf [2]byte
		if _, err := io.ReadFull(st, buf[:]); err != nil || string(buf[:]) != "hi" {
			t.Fatalf("ReadFull = %q, %v", buf, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

type pipeDialer struct {
	dials atomic.Int32
	dial  func(network, addr string) (net.Conn, error)
}

func (d *pipeDialer) Addr() string { return "DIRECT" }

func (d *pipeDialer) Dial(network, addr string) (net.Conn, error) {
	d.dials.Add(1)
	return d.dial(network, addr)
}

func (d *pipeDialer) DialUDP(network, addr string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

type testProxy struct {
	mu      sync.Mutex
	dialFn  func(network, addr string) (net.Conn, error)
	dialer  pipeDialer
	records int
}

func newEchoProxy() *testProxy {
	p := &testProxy{}
	p.dialer.dial = func(network, addr string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			_, _ = io.Copy(s, s)
		}()
		return c, nil
	}
	return p
}

func (p *testProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	p.mu.Lock()
	fn := p.dialFn
	p.mu.Unlock()
	if fn != nil {
		c, err := fn(network, addr)
		return c, &p.dialer, err
	}
	c, err := p.dialer.dial(network, addr)
	return c, &p.dialer, err
}

func (p *testProxy) DialUDP(network, addr string) (net.PacketConn, proxy.UDPDialer, error) {
	return nil, &p.dialer, proxy.ErrNotSupported
}

func (p *testProxy) NextDialer(dstAddr string) proxy.Dialer { return &p.dialer }
func (p *testProxy) Record(dialer proxy.Dialer, success bool) {
	p.mu.Lock()
	p.records++
	p.mu.Unlock()
}

func startClearTextPipeServer(t *testing.T, p proxy.Proxy) (*pipeDialer, func()) {
	t.Helper()
	srv, err := NewClearTextServer("anytlsc://secret@pipe.local:443", p)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	closeAll := func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		mu.Unlock()
	}
	t.Cleanup(closeAll)

	pd := &pipeDialer{
		dial: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			mu.Lock()
			conns = append(conns, s)
			mu.Unlock()
			go srv.(*AnyTLS).Serve(s)
			return c, nil
		},
	}
	return pd, closeAll
}

func assertEcho(t *testing.T, d proxy.Dialer, target, payload string) {
	t.Helper()
	c, err := d.Dial("tcp", target)
	if err != nil {
		t.Fatalf("Dial(%s) error = %v", target, err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != payload {
		t.Fatalf("ReadFull = %q, %v; want %q", buf, err, payload)
	}
}

func TestClientSessionReuseAndStaleRetry(t *testing.T) {
	t.Run("reuse and double close", func(t *testing.T) {
		pd, _ := startClearTextPipeServer(t, newEchoProxy())
		d, err := NewClearTextDialer("anytlsc://secret@pipe.local:443", pd)
		if err != nil {
			t.Fatal(err)
		}
		client := d.(*AnyTLS)
		t.Cleanup(func() {
			for ss := client.popIdleSession(); ss != nil; ss = client.popIdleSession() {
				_ = ss.Close()
			}
		})

		c1, err := d.Dial("tcp", "echo.local:80")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c1, "ping"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c1, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("ReadFull = %q, %v", buf, err)
		}
		if err := c1.Close(); err != nil {
			t.Fatal(err)
		}
		if err := c1.Close(); err != nil {
			t.Fatal(err)
		}

		assertEcho(t, d, "echo.local:80", "pong")
		if got := pd.dials.Load(); got != 1 {
			t.Fatalf("underlying dial count = %d, want 1", got)
		}
	})

	t.Run("stale idle session retry", func(t *testing.T) {
		pd, closeAll := startClearTextPipeServer(t, newEchoProxy())
		d, err := NewClearTextDialer("anytlsc://secret@pipe.local:443", pd)
		if err != nil {
			t.Fatal(err)
		}
		client := d.(*AnyTLS)
		t.Cleanup(func() {
			for ss := client.popIdleSession(); ss != nil; ss = client.popIdleSession() {
				_ = ss.Close()
			}
		})

		assertEcho(t, d, "echo.local:80", "first")
		closeAll()

		assertEcho(t, d, "echo.local:80", "second")
		if got := pd.dials.Load(); got != 2 {
			t.Fatalf("underlying dial count = %d, want 2", got)
		}
	})

	t.Run("target error does not retry or discard session", func(t *testing.T) {
		tp := newEchoProxy()
		tp.dialFn = func(network, addr string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		pd, _ := startClearTextPipeServer(t, tp)
		d, err := NewClearTextDialer("anytlsc://secret@pipe.local:443", pd)
		if err != nil {
			t.Fatal(err)
		}
		client := d.(*AnyTLS)
		t.Cleanup(func() {
			for ss := client.popIdleSession(); ss != nil; ss = client.popIdleSession() {
				_ = ss.Close()
			}
		})

		_, err = d.Dial("tcp", "127.0.0.1:1")
		if !isTargetDialError(err) {
			t.Fatalf("Dial error = %v, want targetDialError", err)
		}
		if got := pd.dials.Load(); got != 1 {
			t.Fatalf("underlying dial count = %d, want 1", got)
		}

		tp.mu.Lock()
		tp.dialFn = nil
		tp.mu.Unlock()
		assertEcho(t, d, "echo.local:80", "ok")
		if got := pd.dials.Load(); got != 1 {
			t.Fatalf("underlying dial count after recovery = %d, want 1", got)
		}
	})

	t.Run("handshake timeout", func(t *testing.T) {
		var mu sync.Mutex
		var stalled []net.Conn
		t.Cleanup(func() {
			mu.Lock()
			for _, c := range stalled {
				_ = c.Close()
			}
			mu.Unlock()
		})

		pd := &pipeDialer{
			dial: func(network, addr string) (net.Conn, error) {
				c, s := net.Pipe()
				mu.Lock()
				stalled = append(stalled, s)
				mu.Unlock()
				return c, nil
			},
		}
		d, err := NewClearTextDialer("anytlsc://secret@pipe.local:443?synackTimeout=100ms", pd)
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		_, err = d.Dial("tcp", "127.0.0.1:1")
		if err == nil {
			t.Fatal("Dial succeeded against stalled server")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Dial took %v, want prompt timeout", elapsed)
		}
	})
}
