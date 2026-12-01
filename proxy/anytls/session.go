package anytls

import (
	"bytes"
	"container/list"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type targetDialError struct {
	msg string
}

func (e *targetDialError) Error() string { return "stream open failed: " + e.msg }

func isTargetDialError(err error) bool {
	var te *targetDialError
	return errors.As(err, &te)
}

type session struct {
	conn net.Conn

	writeMu   sync.Mutex
	writes    list.List
	writeWake chan struct{}
	mu        sync.Mutex
	streams   map[uint32]*stream
	nextID    atomic.Uint32

	incoming  chan *stream
	done      chan struct{}
	closeOnce sync.Once
	err       atomic.Value
	errOnce   sync.Once

	settingsSeen bool
}

type synackResult struct {
	data []byte
}

type frameWrite struct {
	frame    frame
	stream   *stream
	deadline <-chan struct{}
	result   chan frameWriteResult

	// Guarded by session.writeMu.
	elem    *list.Element
	started bool
}

type frameWriteResult struct {
	n   int // payload bytes, excluding the frame header
	err error
}

func newSession(conn net.Conn) *session {
	s := &session{
		conn:      conn,
		streams:   map[uint32]*stream{},
		incoming:  make(chan *stream, 32),
		done:      make(chan struct{}),
		writeWake: make(chan struct{}, 1),
	}
	s.nextID.Store(1)
	go s.writeLoop()
	return s
}

func (s *session) start() {
	go s.readLoop()
}

func (s *session) acceptStream() (*stream, error) {
	select {
	case st, ok := <-s.incoming:
		if !ok {
			return nil, s.Err()
		}
		return st, nil
	case <-s.done:
		return nil, s.Err()
	}
}

func (s *session) openStream() (*stream, error) {
	return s.openStreamWithDeadline(time.Time{})
}

func (s *session) openStreamWithDeadline(deadline time.Time) (*stream, error) {
	id := s.nextID.Add(1) - 1
	st := newStream(id, s)
	st.synack = make(chan synackResult, 1)
	s.mu.Lock()
	if channelClosed(s.done) {
		s.mu.Unlock()
		return nil, s.Err()
	}
	s.streams[id] = st
	s.mu.Unlock()
	if err := s.writeFrameWithDeadline(frame{command: cmdSYN, streamID: id}, deadline); err != nil {
		s.removeStream(id)
		st.abortSYNACK()
		return nil, err
	}
	return st, nil
}

func (s *session) writeFrame(f frame) error {
	return s.writeFrameWithDeadline(f, time.Time{})
}

func (s *session) writeFrameWithDeadline(f frame, deadline time.Time) error {
	var timer <-chan time.Time
	if !deadline.IsZero() {
		wait := time.Until(deadline)
		if wait <= 0 {
			return os.ErrDeadlineExceeded
		}
		t := time.NewTimer(wait)
		defer t.Stop()
		timer = t.C
	}
	req, err := s.queueFrame(f, nil, nil)
	if err != nil {
		return err
	}
	select {
	case result := <-req.result:
		return result.err
	case <-s.done:
		return s.Err()
	case <-timer:
		s.cancelWrite(req)
		select {
		case result := <-req.result:
			return result.err
		default:
			return os.ErrDeadlineExceeded
		}
	}
}

func (s *session) writeStreamFrame(st *stream, f frame) (int, error) {
	if channelClosed(st.done) {
		return 0, errStreamClosed
	}
	deadline := st.writeDeadline.wait()
	if channelClosed(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	req, err := s.queueFrame(f, st, deadline)
	if err != nil {
		return 0, err
	}
	select {
	case result := <-req.result:
		return result.n, result.err
	case <-st.done:
		err = errStreamClosed
	case <-s.done:
		err = s.Err()
	case <-deadline:
		err = os.ErrDeadlineExceeded
	}
	started := s.cancelWrite(req)
	// Prefer the transport result when both completion and cancellation are ready.
	select {
	case result := <-req.result:
		return result.n, result.err
	default:
	}
	if started {
		// The writer owns the whole frame once it starts. Its payload can
		// still reach the peer after this call returns, so count it in n.
		return len(f.data), err
	}
	return 0, err
}

func (s *session) queueFrame(f frame, st *stream, deadline <-chan struct{}) (*frameWrite, error) {
	// A stream may time out while the transport is writing. Own the payload so
	// the caller can reuse its buffer without racing with the session writer.
	f.data = bytes.Clone(f.data)
	req := &frameWrite{frame: f, stream: st, deadline: deadline, result: make(chan frameWriteResult, 1)}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if channelClosed(s.done) {
		return nil, s.Err()
	}
	req.elem = s.writes.PushBack(req)
	select {
	case s.writeWake <- struct{}{}:
	default:
	}
	return req, nil
}

// cancelWrite removes a pending request and reports whether it had already started.
func (s *session) cancelWrite(req *frameWrite) bool {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if req.elem != nil {
		s.writes.Remove(req.elem)
		req.elem = nil
	}
	return req.started
}

func (s *session) writeLoop() {
	for {
		select {
		case <-s.done:
			return
		case <-s.writeWake:
		}
		for {
			s.writeMu.Lock()
			elem := s.writes.Front()
			if elem == nil || channelClosed(s.done) {
				s.writeMu.Unlock()
				break
			}
			req := s.writes.Remove(elem).(*frameWrite)
			req.elem = nil
			if st := req.stream; st != nil {
				if channelClosed(st.done) {
					s.writeMu.Unlock()
					req.result <- frameWriteResult{err: errStreamClosed}
					continue
				}
				if channelClosed(req.deadline) {
					s.writeMu.Unlock()
					req.result <- frameWriteResult{err: os.ErrDeadlineExceeded}
					continue
				}
			}
			req.started = true
			s.writeMu.Unlock()
			// An in-flight frame must finish intact even if its stream times out.
			// Only closing the session may interrupt the shared transport write.
			n, err := writeFrame(s.conn, req.frame)
			req.result <- frameWriteResult{n: n, err: err}
			close(req.result)
			if err != nil {
				s.setErr(err)
				s.Close()
				return
			}
		}
	}
}

func (s *session) readLoop() {
	for {
		f, err := readFrame(s.conn)
		if err != nil {
			s.setErr(err)
			s.Close()
			return
		}
		if err := s.handleFrame(f); err != nil {
			s.setErr(err)
			s.Close()
			return
		}
	}
}

func (s *session) handleFrame(f frame) error {
	switch f.command {
	case cmdWaste:
		return nil
	case cmdHeartRequest:
		return s.writeFrame(frame{command: cmdHeartResponse, streamID: f.streamID})
	case cmdHeartResponse:
		return nil
	case cmdSettings:
		m := parseSettings(f.data)
		s.settingsSeen = true
		if settingsVersion(m) >= 2 {
			return s.writeFrame(frame{command: cmdServerSettings, data: serverSettings()})
		}
	case cmdServerSettings:
		return nil
	case cmdAlert:
		return errors.New("alert: " + string(f.data))
	case cmdUpdatePaddingScheme:
		return nil
	case cmdSYN:
		if !s.settingsSeen {
			_ = s.writeFrame(frame{command: cmdAlert, data: []byte("cmdSYN received before cmdSettings")})
			return errors.New("cmdSYN received before cmdSettings")
		}
		st := newStream(f.streamID, s)
		s.mu.Lock()
		s.streams[f.streamID] = st
		s.mu.Unlock()
		select {
		case s.incoming <- st:
		case <-s.done:
		}
	case cmdSYNACK:
		if st := s.getStream(f.streamID); st != nil {
			st.resolveSYNACK(f.data)
		}
	case cmdPSH:
		if st := s.getStream(f.streamID); st != nil {
			st.resolveSYNACK(nil)
			st.push(f.data)
		}
	case cmdFIN:
		if st := s.getStream(f.streamID); st != nil {
			st.closeRead()
			st.abortSYNACK()
			s.removeStream(f.streamID)
		}
	default:
		return errors.New("unknown command")
	}
	return nil
}

func (s *session) getStream(id uint32) *stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *session) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *session) setErr(err error) {
	if err != nil {
		s.errOnce.Do(func() { s.err.Store(err) })
	}
}

func (s *session) Err() error {
	if v := s.err.Load(); v != nil {
		return v.(error)
	}
	return net.ErrClosed
}

func (s *session) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.conn.Close()
		s.writeMu.Lock()
		for elem := s.writes.Front(); elem != nil; elem = elem.Next() {
			elem.Value.(*frameWrite).elem = nil
		}
		s.writes.Init()
		s.writeMu.Unlock()
		s.mu.Lock()
		for _, st := range s.streams {
			st.readDeadline.stop()
			st.writeDeadline.stop()
			st.abortSYNACK()
		}
		s.streams = map[uint32]*stream{}
		s.mu.Unlock()
	})
	return nil
}
