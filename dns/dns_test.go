package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nadoo/glider/pkg/pool"
	"github.com/nadoo/glider/proxy"
)

func TestLruCache(t *testing.T) {
	c := NewLruCache(3)
	// Sentinel keys exist initially; querying non-existent key returns nil, false.
	if v, exp := c.Get("missing"); v != nil || exp {
		t.Fatalf("Get(missing) = %v, %v", v, exp)
	}

	// Permanent ttl == 0 goes into store.
	c.Set("static", []byte("perm"), 0)
	if v, exp := c.Get("static"); string(v) != "perm" || exp {
		t.Fatalf("Get(static) = %q, %v", v, exp)
	}

	// Eviction order: sentinel head/tail take 2 slots initially, then real keys evict oldest.
	c.Set("k1", []byte("v1"), 60)
	c.Set("k2", []byte("v2"), 60)
	c.Set("k3", []byte("v3"), 60)
	// Touch k1 so k2 becomes tail.
	if v, exp := c.Get("k1"); string(v) != "v1" || exp {
		t.Fatalf("Get(k1) = %q, %v", v, exp)
	}
	c.Set("k4", []byte("v4"), 60)
	if v, _ := c.Get("k2"); v != nil {
		t.Fatalf("expected k2 to be evicted, got %q", v)
	}

	// Update existing key.
	c.Set("k1", []byte("v1-new"), 60)
	if v, exp := c.Get("k1"); string(v) != "v1-new" || exp {
		t.Fatalf("updated Get(k1) = %q, %v", v, exp)
	}

	// Expired entry returns (val, true).
	c.mu.Lock()
	c.cache["k1"].exp = time.Now().Add(-5 * time.Second).Unix()
	c.mu.Unlock()
	if v, exp := c.Get("k1"); string(v) != "v1-new" || !exp {
		t.Fatalf("expired Get(k1) = %q, %v; want expired=true", v, exp)
	}
}

func TestUPStream(t *testing.T) {
	u := NewUPStream([]string{"1.1.1.1", "8.8.8.8:5353"})
	if u.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", u.Len())
	}
	if u.Server() != "1.1.1.1:53" {
		t.Fatalf("Server() = %q, want 1.1.1.1:53", u.Server())
	}
	if got := u.SwitchIf("8.8.8.8:5353"); got != "1.1.1.1:53" {
		t.Fatalf("SwitchIf(non-current) = %q, want 1.1.1.1:53", got)
	}
	if got := u.SwitchIf("1.1.1.1:53"); got != "8.8.8.8:5353" {
		t.Fatalf("SwitchIf(current) = %q, want 8.8.8.8:5353", got)
	}
	if got := u.Switch(); got != "1.1.1.1:53" {
		t.Fatalf("Switch() = %q, want 1.1.1.1:53", got)
	}
}

func TestMessageMarshalUnmarshal(t *testing.T) {
	// Query round-trip with auto-ID and TC bit.
	q := NewMessage(0, QueryMsg)
	if q.ID == 0 {
		// Random ID could theoretically be 0, set explicitly for deterministic round-trip below.
		q.ID = 0x1234
	}
	q.SetTC(1)
	if err := q.SetQuestion(NewQuestion(QTypeA, "www.example.com")); err != nil {
		t.Fatal(err)
	}
	rawQ, err := q.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsedQ, err := UnmarshalMessage(rawQ)
	if err != nil {
		t.Fatalf("UnmarshalMessage(query) error = %v", err)
	}
	if parsedQ.ID != q.ID || parsedQ.Question.QNAME != "www.example.com" || parsedQ.Question.QTYPE != QTypeA {
		t.Fatalf("parsed query mismatch: %+v / %+v", parsedQ.Header, parsedQ.Question)
	}

	// Response with A and AAAA RRs.
	resp := NewMessage(0x4321, ResponseMsg)
	_ = resp.SetQuestion(NewQuestion(QTypeA, "dual.example.com"))
	_ = resp.AddAnswer(&RR{
		NAME:     "dual.example.com",
		TYPE:     QTypeA,
		CLASS:    ClassINET,
		TTL:      120,
		RDLENGTH: 4,
		RDATA:    []byte{93, 184, 216, 34},
	})
	ip6 := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")
	_ = resp.AddAnswer(&RR{
		NAME:     "dual.example.com",
		TYPE:     QTypeAAAA,
		CLASS:    ClassINET,
		TTL:      300,
		RDLENGTH: 16,
		RDATA:    ip6.AsSlice(),
	})

	rawResp, err := resp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsedResp, err := UnmarshalMessage(rawResp)
	if err != nil {
		t.Fatalf("UnmarshalMessage(resp) error = %v", err)
	}
	if len(parsedResp.Answers) != 2 {
		t.Fatalf("Answers len = %d, want 2", len(parsedResp.Answers))
	}
	if parsedResp.Answers[0].IP.String() != "93.184.216.34" || parsedResp.Answers[1].IP != ip6 {
		t.Fatalf("unexpected parsed answer IPs: %v, %v", parsedResp.Answers[0].IP, parsedResp.Answers[1].IP)
	}

	// Compressed domain pointer (0xC0 0x0C pointing to question QNAME at offset 12).
	var comp bytes.Buffer
	h := Header{ID: 0x5555, Bits: uint16(ResponseMsg) << 15, QDCOUNT: 1, ANCOUNT: 1}
	_, _ = h.MarshalTo(&comp)
	_, _ = NewQuestion(QTypeA, "comp.example.com").MarshalTo(&comp)
	comp.Write([]byte{0xC0, 0x0C}) // compressed NAME
	var rrMeta [10]byte
	binary.BigEndian.PutUint16(rrMeta[0:2], QTypeA)
	binary.BigEndian.PutUint16(rrMeta[2:4], ClassINET)
	binary.BigEndian.PutUint32(rrMeta[4:8], 60)
	binary.BigEndian.PutUint16(rrMeta[8:10], 4)
	comp.Write(rrMeta[:])
	comp.Write([]byte{1, 2, 3, 4})

	parsedComp, err := UnmarshalMessage(comp.Bytes())
	if err != nil {
		t.Fatalf("UnmarshalMessage(compressed) error = %v", err)
	}
	if parsedComp.Answers[0].NAME != "comp.example.com" || parsedComp.Answers[0].IP.String() != "1.2.3.4" {
		t.Fatalf("compressed RR mismatch: %+v", parsedComp.Answers[0])
	}

	// Error cases.
	if _, err := UnmarshalMessage([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short message")
	}
	if err := UnmarshalHeader(nil, nil); err == nil {
		t.Fatal("expected error for nil header")
	}
	if err := UnmarshalHeader([]byte{1, 2}, &Header{}); err == nil {
		t.Fatal("expected error for short header")
	}
	if _, err := (&Message{}).UnmarshalQuestion([]byte{1, 2}, nil); err == nil {
		t.Fatal("expected error for nil question")
	}
	if _, err := (&Message{}).UnmarshalQuestion([]byte{1, 2}, &Question{}); err == nil {
		t.Fatal("expected error for short question")
	}
	if _, err := (&Message{}).UnmarshalRR(0, nil); err == nil {
		t.Fatal("expected error for nil rr")
	}
	if _, err := (&Message{unMarshaled: []byte{64, 'a'}}).UnmarshalDomainTo(&strings.Builder{}, []byte{64, 'a'}); err == nil {
		t.Fatal("expected error for label > 63")
	}
	if _, err := (&Message{}).UnmarshalDomainTo(&strings.Builder{}, []byte{10, 'a'}); err == nil {
		t.Fatal("expected error for label > msg length")
	}
	if _, err := (&Message{}).UnmarshalDomainTo(&strings.Builder{}, []byte{0xC0}); err == nil {
		t.Fatal("expected error for truncated compression pointer")
	}
	if err := (&Message{unMarshaled: []byte{0}}).UnmarshalDomainPointTo(&strings.Builder{}, 99); err == nil {
		t.Fatal("expected error for pointer offset > msg length")
	}
}

type dnsMockDialer struct {
	addr string
	dial func(network, addr string) (net.Conn, error)
}

func (d *dnsMockDialer) Addr() string                                { return d.addr }
func (d *dnsMockDialer) Dial(network, addr string) (net.Conn, error) { return d.dial(network, addr) }
func (d *dnsMockDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

type dnsMockProxy struct {
	next   func(dstAddr string) proxy.Dialer
	record func(dialer proxy.Dialer, success bool)
}

func (p *dnsMockProxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	d := p.next(addr)
	c, err := d.Dial(network, addr)
	return c, d, err
}
func (p *dnsMockProxy) DialUDP(network, addr string) (net.PacketConn, proxy.UDPDialer, error) {
	return nil, p.next(addr), proxy.ErrNotSupported
}
func (p *dnsMockProxy) NextDialer(dstAddr string) proxy.Dialer { return p.next(dstAddr) }
func (p *dnsMockProxy) Record(dialer proxy.Dialer, success bool) {
	if p.record != nil {
		p.record(dialer, success)
	}
}

func buildQueryBytes(t *testing.T, id uint16, qtype uint16, domain string) []byte {
	t.Helper()
	m := NewMessage(id, QueryMsg)
	_ = m.SetQuestion(NewQuestion(qtype, domain))
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func buildRespBytes(t *testing.T, id uint16, domain, ip string, ttl uint32) []byte {
	t.Helper()
	m, err := MakeResponse(domain, ip, ttl)
	if err != nil {
		t.Fatal(err)
	}
	m.ID = id
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestClientRecordsUpstreamAndExchange(t *testing.T) {
	var networks []string
	var targets []string
	var mu sync.Mutex
	var recordFalse atomic.Int32

	directDialer := &dnsMockDialer{
		addr: "DIRECT",
		dial: func(network, addr string) (net.Conn, error) {
			mu.Lock()
			networks = append(networks, network)
			targets = append(targets, addr)
			mu.Unlock()

			if addr == "1.1.1.1:53" {
				return nil, errors.New("upstream 1 down")
			}

			c, s := net.Pipe()
			go func() {
				defer s.Close()
				if network == "tcp" {
					var lbuf [2]byte
					if _, err := io.ReadFull(s, lbuf[:]); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
					if _, err := io.ReadFull(s, req); err != nil {
						return
					}
					msg, err := UnmarshalMessage(req)
					if err != nil {
						return
					}
					resp := buildRespBytes(t, msg.ID, msg.Question.QNAME, "9.9.9.9", 60)
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
					_, _ = s.Write(append(outLen[:], resp...))
					return
				}
				buf := make([]byte, UDPMaxLen)
				n, err := s.Read(buf)
				if err != nil {
					return
				}
				msg, err := UnmarshalMessage(buf[:n])
				if err != nil {
					return
				}
				resp := buildRespBytes(t, msg.ID, msg.Question.QNAME, "8.8.4.4", 15)
				_, _ = s.Write(resp)
			}()
			return c, nil
		},
	}

	rejectDialer := &dnsMockDialer{addr: "REJECT"}
	failingDialer := &dnsMockDialer{
		addr: "PROXY",
		dial: func(network, addr string) (net.Conn, error) { return nil, errors.New("proxy down") },
	}

	pxy := &dnsMockProxy{
		next: func(dstAddr string) proxy.Dialer {
			if strings.HasPrefix(dstAddr, "blocked.test") {
				return rejectDialer
			}
			if strings.HasPrefix(dstAddr, "broken.test") {
				return failingDialer
			}
			return directDialer
		},
		record: func(d proxy.Dialer, success bool) {
			if !success {
				recordFalse.Add(1)
			}
		},
	}

	cfg := &Config{
		Servers:   []string{"1.1.1.1:53", "8.8.8.8"},
		Timeout:   2,
		MaxTTL:    120,
		MinTTL:    30,
		CacheSize: 16,
		NoAAAA:    true,
		Records:   []string{"custom.test/10.20.30.40", "badrecord"},
	}
	cli, err := NewClient(pxy, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var handled []string
	cli.AddHandler(func(domain string, ip netip.Addr) error {
		handled = append(handled, domain+"="+ip.String())
		return nil
	})

	// 1. Custom record hit.
	resp, err := cli.Exchange(buildQueryBytes(t, 0x1111, QTypeA, "custom.test"), "127.0.0.1:1000", false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := UnmarshalMessage(resp)
	if err != nil || m.ID != 0x1111 || m.Answers[0].IP.String() != "10.20.30.40" {
		t.Fatalf("custom record response mismatch: %+v, err=%v", m, err)
	}

	// 2. NoAAAA returns response with QR bit set.
	aaaaResp, err := cli.Exchange(buildQueryBytes(t, 0x2222, QTypeAAAA, "example.com"), "127.0.0.1:1000", false)
	if err != nil {
		t.Fatal(err)
	}
	if aaaaResp[2]&0x80 == 0 {
		t.Fatal("NoAAAA did not set QR response bit")
	}

	// 3. Upstream failover + UDP exchange + handler invocation + cache population.
	resp, err = cli.Exchange(buildQueryBytes(t, 0x3333, QTypeA, "blocked.test"), "127.0.0.1:1000", false)
	if err != nil {
		t.Fatal(err)
	}
	m, err = UnmarshalMessage(resp)
	if err != nil || m.Answers[0].IP.String() != "8.8.4.4" {
		t.Fatalf("UDP failover response mismatch: %+v, err=%v", m, err)
	}
	if len(handled) != 1 || handled[0] != "blocked.test=8.8.4.4" {
		t.Fatalf("handlers = %v", handled)
	}

	// 4. Fresh cache hit rewrites query ID without hitting upstream again.
	respCached, err := cli.Exchange(buildQueryBytes(t, 0x4444, QTypeA, "blocked.test"), "127.0.0.1:1000", false)
	if err != nil {
		t.Fatal(err)
	}
	mCached, err := UnmarshalMessage(respCached)
	if err != nil || mCached.ID != 0x4444 || mCached.Answers[0].IP.String() != "8.8.4.4" {
		t.Fatalf("cached response mismatch: %+v, err=%v", mCached, err)
	}

	// 5. SetServers + UpStream domain suffix lookup + TCP preference.
	cli.SetServers("sub.corp.local", []string{"127.0.0.53"})
	cli.SetServers("corp.local", []string{"127.0.0.54"})
	// UpStream checks shortest suffix from right to left ("corp.local" first).
	if got := cli.UpStream("a.sub.corp.local").Server(); got != "127.0.0.54:53" {
		t.Fatalf("UpStream = %q, want 127.0.0.54:53", got)
	}
	respTCP, err := cli.Exchange(buildQueryBytes(t, 0x5555, QTypeA, "host.corp.local"), "127.0.0.1:1000", true)
	if err != nil {
		t.Fatal(err)
	}
	mTCP, err := UnmarshalMessage(respTCP)
	if err != nil || mTCP.Answers[0].IP.String() != "9.9.9.9" {
		t.Fatalf("TCP response mismatch: %+v, err=%v", mTCP, err)
	}

	// 6. All upstreams failing calls proxy.Record(dialer, false).
	if _, err := cli.Exchange(buildQueryBytes(t, 0x6666, QTypeA, "broken.test"), "127.0.0.1:1000", false); err == nil {
		t.Fatal("expected error for broken.test")
	}
	if recordFalse.Load() == 0 {
		t.Fatal("proxy.Record(dialer, false) was not called")
	}

	// 7. Expired cache hit triggers background refresh (synchronized via channel).
	refreshDone := make(chan struct{}, 1)
	cli.SetServers("refresh.test", []string{"10.0.0.53:53"})
	origDial := directDialer.dial
	directDialer.dial = func(network, addr string) (net.Conn, error) {
		c, err := origDial(network, addr)
		if addr == "10.0.0.53:53" {
			select {
			case refreshDone <- struct{}{}:
			default:
			}
		}
		return c, err
	}
	cli.cache.Set(qKey(NewQuestion(QTypeA, "refresh.test")), buildRespBytes(t, 1, "refresh.test", "1.2.3.4", 60), 60)
	cli.cache.mu.Lock()
	cli.cache.cache[qKey(NewQuestion(QTypeA, "refresh.test"))].exp = time.Now().Add(-time.Second).Unix()
	cli.cache.mu.Unlock()

	staleResp, err := cli.Exchange(buildQueryBytes(t, 0x7777, QTypeA, "refresh.test"), "127.0.0.1:1000", true)
	if err != nil {
		t.Fatal(err)
	}
	if mStale, err := UnmarshalMessage(staleResp); err != nil || mStale.ID != 0x7777 {
		t.Fatalf("stale response mismatch: %+v, err=%v", mStale, err)
	}
	select {
	case <-refreshDone:
	case <-time.After(2 * time.Second):
		t.Fatal("expired cache did not trigger background refresh")
	}
}

type fakePacketConn struct {
	written []byte
	to      net.Addr
}

func (f *fakePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.written = append([]byte(nil), p...)
	f.to = addr
	return len(p), nil
}
func (f *fakePacketConn) Close() error                     { return nil }
func (f *fakePacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestServerServePacketAndServeTCP(t *testing.T) {
	pxy := &dnsMockProxy{next: func(string) proxy.Dialer { return &dnsMockDialer{addr: "DIRECT"} }}
	srv, err := NewServer("127.0.0.1:0", pxy, &Config{
		Servers:   []string{"8.8.8.8"},
		MaxTTL:    60,
		CacheSize: 8,
		Records:   []string{"srv.test/127.0.0.2"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// ServePacket uses pool.PutBuffer(reqBytes), so allocate reqBytes via pool.GetBuffer.
	q := buildQueryBytes(t, 0x1010, QTypeA, "srv.test")
	reqBuf := pool.GetBuffer(len(q))
	copy(reqBuf, q)

	fpc := &fakePacketConn{}
	caddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	srv.ServePacket(fpc, caddr, reqBuf)
	mPkt, err := UnmarshalMessage(fpc.written)
	if err != nil || mPkt.ID != 0x1010 || mPkt.Answers[0].IP.String() != "127.0.0.2" {
		t.Fatalf("ServePacket response mismatch: %+v, err=%v", mPkt, err)
	}

	// ServeTCP over net.Pipe.
	c, s := net.Pipe()
	defer c.Close()
	go srv.ServeTCP(s)

	var lenHdr [2]byte
	binary.BigEndian.PutUint16(lenHdr[:], uint16(len(q)))
	if _, err := c.Write(append(lenHdr[:], q...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, lenHdr[:]); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, binary.BigEndian.Uint16(lenHdr[:]))
	if _, err := io.ReadFull(c, respBuf); err != nil {
		t.Fatal(err)
	}
	mTCP, err := UnmarshalMessage(respBuf)
	if err != nil || mTCP.ID != 0x1010 || mTCP.Answers[0].IP.String() != "127.0.0.2" {
		t.Fatalf("ServeTCP response mismatch: %+v, err=%v", mTCP, err)
	}
}
