package anytls

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/pkg/socks"
	"github.com/nadoo/glider/proxy"
)

func init() {
	proxy.RegisterDialer("anytls", NewAnyTLSDialer)
	proxy.RegisterDialer("anytlsc", NewClearTextDialer)
}

func NewAnyTLSDialer(s string, d proxy.Dialer) (proxy.Dialer, error) {
	a, err := NewAnyTLS(s, d, nil)
	if err != nil {
		return nil, fmt.Errorf("[anytls] create instance error: %s", err)
	}
	a.tlsConfig, err = loadClientTLSConfig(a.serverName, a.certFile, a.skipVerify)
	return a, err
}

func NewClearTextDialer(s string, d proxy.Dialer) (proxy.Dialer, error) {
	a, err := NewAnyTLS(s, d, nil)
	if err != nil {
		return nil, fmt.Errorf("[anytlsc] create instance error: %s", err)
	}
	a.withTLS = false
	return a, nil
}

func (s *AnyTLS) Dial(network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, proxy.ErrNotSupported
	}
	raw := socks.ParseAddr(addr)
	if raw == nil {
		return nil, fmt.Errorf("[anytls] invalid target address: %s", addr)
	}
	st, err := s.dialStream(raw, nil)
	if err != nil {
		return nil, err
	}
	return &clientConn{stream: st, release: s.putIdleSession}, nil
}

func (s *AnyTLS) DialUDP(network, addr string) (net.PacketConn, error) {
	if network != "udp" && network != "udp4" && network != "udp6" {
		return nil, proxy.ErrNotSupported
	}
	target := socks.ParseAddr(addr)
	if target == nil {
		return nil, fmt.Errorf("[anytls] invalid target address: %s", addr)
	}
	raw := socks.ParseAddr(net.JoinHostPort(uotV2MagicHost, "0"))
	if raw == nil {
		return nil, fmt.Errorf("[anytls] invalid udp-over-tcp target address")
	}
	extra := make([]byte, 1+len(target))
	extra[0] = 1
	copy(extra[1:], target)
	st, err := s.dialStream(raw, extra)
	if err != nil {
		return nil, err
	}
	return &clientPacketConn{PacketConn: newUOTPacketConn(st, target), stream: st, release: s.putIdleSession}, nil
}

const maxIdleSessions = 32

type idleSession struct {
	s         *session
	idleSince time.Time
}

func (s *AnyTLS) handshakeDeadline() time.Time {
	if s.synackTimeout > 0 {
		return time.Now().Add(s.synackTimeout)
	}
	return time.Time{}
}

func (s *AnyTLS) dialStream(raw, extra []byte) (*stream, error) {
	deadline := s.handshakeDeadline()
	if ss := s.popIdleSession(); ss != nil {
		st, err := openClientStream(ss, raw, extra, deadline)
		if err == nil {
			return st, nil
		}
		if isTargetDialError(err) {
			_ = closeClientSession(st, s.putIdleSession)
			return nil, err
		}
		if st != nil {
			_ = st.Close()
		}
		_ = ss.Close()
		deadline = s.handshakeDeadline()
	}

	ss, err := s.newClientSession(deadline)
	if err != nil {
		return nil, err
	}
	st, err := openClientStream(ss, raw, extra, deadline)
	if err != nil {
		if isTargetDialError(err) {
			_ = closeClientSession(st, s.putIdleSession)
			return nil, err
		}
		if st != nil {
			_ = st.Close()
		}
		_ = ss.Close()
		return nil, err
	}
	return st, nil
}

func openClientStream(ss *session, raw, extra []byte, deadline time.Time) (*stream, error) {
	st, err := ss.openStreamWithDeadline(deadline)
	if err != nil {
		return nil, err
	}
	if !deadline.IsZero() {
		_ = st.SetWriteDeadline(deadline)
	}
	if _, err := st.Write(raw); err != nil {
		return st, err
	}
	if len(extra) > 0 {
		if _, err := st.Write(extra); err != nil {
			return st, err
		}
	}
	if !deadline.IsZero() {
		_ = st.SetWriteDeadline(time.Time{})
	}
	var wait time.Duration
	if !deadline.IsZero() {
		wait = time.Until(deadline)
		if wait <= 0 {
			return st, os.ErrDeadlineExceeded
		}
	}
	if err := st.waitSYNACK(wait); err != nil {
		return st, err
	}
	return st, nil
}

func (s *AnyTLS) popIdleSession() *session {
	var expired []*session
	defer func() {
		for _, ss := range expired {
			_ = ss.Close()
		}
	}()

	s.idleMu.Lock()
	defer s.idleMu.Unlock()

	var picked *session
	for len(s.idle) > 0 {
		n := len(s.idle)
		it := s.idle[n-1]
		s.idle[n-1] = idleSession{}
		s.idle = s.idle[:n-1]
		if channelClosed(it.s.done) || s.idleTimeout <= 0 || time.Since(it.idleSince) >= s.idleTimeout {
			expired = append(expired, it.s)
			continue
		}
		picked = it.s
		break
	}
	if len(s.idle) == 0 && s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	return picked
}

func (s *AnyTLS) putIdleSession(ss *session) {
	if ss == nil {
		return
	}
	if channelClosed(ss.done) || s.idleTimeout <= 0 {
		_ = ss.Close()
		return
	}

	var dropped []*session
	defer func() {
		for _, d := range dropped {
			_ = d.Close()
		}
	}()

	s.idleMu.Lock()
	defer s.idleMu.Unlock()

	now := time.Now()
	kept := s.idle[:0]
	for _, it := range s.idle {
		if channelClosed(it.s.done) || now.Sub(it.idleSince) >= s.idleTimeout {
			dropped = append(dropped, it.s)
			continue
		}
		kept = append(kept, it)
	}
	s.idle = kept

	if len(s.idle) >= maxIdleSessions {
		dropped = append(dropped, s.idle[0].s)
		copy(s.idle, s.idle[1:])
		s.idle[len(s.idle)-1] = idleSession{}
		s.idle = s.idle[:len(s.idle)-1]
	}

	s.idle = append(s.idle, idleSession{s: ss, idleSince: now})
	if s.idleTimer == nil {
		s.idleTimer = time.AfterFunc(s.idleTimeout, s.cleanupIdleSessions)
	}
}

func (s *AnyTLS) cleanupIdleSessions() {
	var expired []*session
	defer func() {
		for _, ss := range expired {
			_ = ss.Close()
		}
	}()

	s.idleMu.Lock()
	defer s.idleMu.Unlock()

	now := time.Now()
	kept := s.idle[:0]
	for _, it := range s.idle {
		if channelClosed(it.s.done) || s.idleTimeout <= 0 || now.Sub(it.idleSince) >= s.idleTimeout {
			expired = append(expired, it.s)
			continue
		}
		kept = append(kept, it)
	}
	for i := len(kept); i < len(s.idle); i++ {
		s.idle[i] = idleSession{}
	}
	s.idle = kept

	if len(s.idle) == 0 {
		s.idleTimer = nil
		return
	}
	next := max(s.idleTimeout-now.Sub(s.idle[0].idleSince), time.Millisecond)
	if s.idleTimer != nil {
		s.idleTimer.Reset(next)
	} else {
		s.idleTimer = time.AfterFunc(next, s.cleanupIdleSessions)
	}
}

func (s *AnyTLS) newClientSession(deadline time.Time) (*session, error) {
	rc, err := s.dialer.Dial("tcp", s.addr)
	if err != nil {
		log.F("[anytls] dial to %s error: %s", s.addr, err)
		return nil, err
	}
	c := rc
	if !deadline.IsZero() {
		_ = c.SetDeadline(deadline)
	}
	if s.withTLS {
		tc := tls.Client(rc, s.tlsConfig)
		if err := tc.Handshake(); err != nil {
			_ = rc.Close()
			return nil, err
		}
		c = tc
	}
	if err := writeAuth(c, s.password, s.padding.authPaddingLen()); err != nil {
		_ = c.Close()
		return nil, err
	}
	if _, err := writeFrame(c, frame{command: cmdSettings, data: clientSettings(s.padding)}); err != nil {
		_ = c.Close()
		return nil, err
	}
	if !deadline.IsZero() {
		_ = c.SetDeadline(time.Time{})
	}
	ss := newSession(c)
	ss.start()
	return ss, nil
}

type clientConn struct {
	*stream
	release   func(*session)
	closeOnce sync.Once
}

func (c *clientConn) Close() error {
	c.closeOnce.Do(func() {
		_ = closeClientSession(c.stream, c.release)
	})
	return nil
}

type clientPacketConn struct {
	net.PacketConn
	stream    *stream
	release   func(*session)
	closeOnce sync.Once
}

func (c *clientPacketConn) Close() error {
	c.closeOnce.Do(func() {
		_ = closeClientSession(c.stream, c.release)
	})
	return nil
}

const clientFINTimeout = time.Second

// Give FIN a chance to reach the transport before tearing down or returning
// the session to the idle pool, while keeping standalone stream.Close nonblocking.
func closeClientSession(st *stream, release func(*session)) error {
	_ = st.Close()
	reusable := false
	if st.fin != nil {
		timer := time.NewTimer(clientFINTimeout)
		defer timer.Stop()
		select {
		case res, ok := <-st.fin.result:
			reusable = ok && res.err == nil && !channelClosed(st.s.done)
		case <-st.s.done:
		case <-timer.C:
		}
	}
	if release != nil && reusable {
		release(st.s)
		return nil
	}
	_ = st.s.Close()
	return nil
}
