package rule

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nadoo/glider/proxy"
)

type mockDialer struct {
	addr    string
	dialFn  func(network, addr string) (net.Conn, error)
	udpFn   func(network, addr string) (net.PacketConn, error)
	dialCnt int
}

func (m *mockDialer) Addr() string { return m.addr }
func (m *mockDialer) Dial(network, addr string) (net.Conn, error) {
	m.dialCnt++
	if m.dialFn != nil {
		return m.dialFn(network, addr)
	}
	return nil, errors.New("dial failed")
}
func (m *mockDialer) DialUDP(network, addr string) (net.PacketConn, error) {
	if m.udpFn != nil {
		return m.udpFn(network, addr)
	}
	return nil, proxy.ErrNotSupported
}

func TestConfigFileAndListDir(t *testing.T) {
	dir := t.TempDir()
	ruleFile := filepath.Join(dir, "sample.rule")
	content := `
forward=direct://
strategy=lha
check=tcp://127.0.0.1:80
checkinterval=15
checktimeout=5
checklatencysamples=4
checktolerance=50
checkdisabledonly=true
maxfailures=3
dialtimeout=2
relaytimeout=6
dnsserver=1.1.1.1:53
ipset=myipset
nftset=inet/custom/mynft
domain=example.com
domain=example.org
ip=1.2.3.4
cidr=10.0.0.0/8
`
	if err := os.WriteFile(ruleFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.rule"), 0o700); err != nil {
		t.Fatal(err)
	}

	cfg, err := NewConfFromFile(ruleFile)
	if err != nil {
		t.Fatalf("NewConfFromFile error = %v", err)
	}
	if cfg.Strategy.Strategy != "lha" || cfg.Strategy.MaxFailures != 3 || !cfg.Strategy.CheckDisabledOnly ||
		cfg.Strategy.CheckTolerance != 50 || cfg.Strategy.CheckLatencySamples != 4 ||
		cfg.IPSet != "myipset" || cfg.NFTSet != "inet/custom/mynft" ||
		len(cfg.Domain) != 2 || len(cfg.IP) != 1 || len(cfg.CIDR) != 1 || len(cfg.DNSServers) != 1 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	if _, err := NewConfFromFile(filepath.Join(dir, "missing.rule")); err == nil {
		t.Fatal("NewConfFromFile succeeded on missing file")
	}

	files, err := ListDir(dir, ".RULE")
	if err != nil {
		t.Fatalf("ListDir error = %v", err)
	}
	if len(files) != 1 || files[0] != ruleFile {
		t.Fatalf("ListDir = %v, want [%s]", files, ruleFile)
	}
	if _, err := ListDir(filepath.Join(dir, "nonexistent"), ".rule"); err == nil {
		t.Fatal("ListDir succeeded on nonexistent dir")
	}
}

func TestForwarderLifecycle(t *testing.T) {
	f, err := ForwarderFromURL("direct://,direct://#priority=10&interface=127.0.0.1", "", time.Second, 0)
	if err != nil {
		t.Fatalf("ForwarderFromURL error = %v", err)
	}
	if f.Priority() != 10 || f.Addr() != "DIRECT" || f.URL() == "" {
		t.Fatalf("unexpected forwarder metadata: priority=%d addr=%q url=%q", f.Priority(), f.Addr(), f.URL())
	}
	if f.Enabled() {
		t.Fatal("ForwarderFromURL forwarder should start disabled")
	}

	if _, err := ForwarderFromURL("unknown_scheme_xyz://1.2.3.4:1", "", time.Second, 0); err == nil {
		t.Fatal("ForwarderFromURL succeeded with unknown scheme")
	}
	if _, err := ForwarderFromURL("direct://", "nonexistent_iface_xyz", time.Second, 0); err == nil {
		t.Fatal("ForwarderFromURL succeeded with invalid interface")
	}

	df, err := DirectForwarder("127.0.0.1", time.Second, 0)
	if err != nil || !df.Enabled() {
		t.Fatalf("DirectForwarder = %v, %v (want enabled)", df, err)
	}

	transitions := 0
	df.AddHandler(func(*Forwarder) { transitions++ })
	df.SetMaxFailures(2)
	if df.MaxFailures() != 2 {
		t.Fatalf("MaxFailures = %d, want 2", df.MaxFailures())
	}

	// Swap in failing dialer to test Dial + IncFailures.
	df.Dialer = &mockDialer{addr: "MOCK"}
	if _, err := df.Dial("tcp", "1.2.3.4:80"); err == nil {
		t.Fatal("expected dial error")
	}
	if df.Failures() != 1 || !df.Enabled() {
		t.Fatalf("after 1 failure: failures=%d enabled=%v", df.Failures(), df.Enabled())
	}
	_, _ = df.Dial("tcp", "1.2.3.4:80")
	if df.Failures() != 2 || df.Enabled() || transitions != 1 {
		t.Fatalf("after 2 failures: failures=%d enabled=%v transitions=%d", df.Failures(), df.Enabled(), transitions)
	}
	// Duplicate Disable should not trigger handler again.
	df.Disable()
	if transitions != 1 {
		t.Fatalf("duplicate Disable triggered handler: transitions=%d", transitions)
	}
	df.Enable()
	if !df.Enabled() || df.Failures() != 0 || transitions != 2 {
		t.Fatalf("after Enable: enabled=%v failures=%d transitions=%d", df.Enabled(), df.Failures(), transitions)
	}

	// MaxFailures == 0 disables auto-disable.
	df.SetMaxFailures(0)
	df.IncFailures()
	if !df.Enabled() {
		t.Fatal("MaxFailures=0 should not disable forwarder")
	}
	df.SetLatency(42)
	if df.Latency() != 42 {
		t.Fatalf("Latency = %d, want 42", df.Latency())
	}
}

func makeForwarder(addr string, priority uint32, enabled bool, latency int64) *Forwarder {
	f := &Forwarder{Dialer: &mockDialer{addr: addr}, addr: addr}
	f.SetPriority(priority)
	f.SetLatency(latency)
	if !enabled {
		f.Disable()
	}
	return f
}

func TestFwdrGroupSchedulingAndFailover(t *testing.T) {
	f1 := makeForwarder("f1", 10, true, 100*int64(time.Millisecond))
	f2 := makeForwarder("f2", 10, true, 20*int64(time.Millisecond))
	f3 := makeForwarder("f3", 5, true, 10*int64(time.Millisecond))

	// RR strategy + priority sorting.
	gRR := newFwdrGroup("rr", []*Forwarder{f3, f1, f2}, &Strategy{Strategy: "rr", CheckLatencySamples: 4})
	if gRR.Priority() != 10 {
		t.Fatalf("Priority = %d, want 10", gRR.Priority())
	}
	got1, got2 := gRR.NextDialer("a:80").Addr(), gRR.NextDialer("a:80").Addr()
	if got1 == got2 || (got1 != "f1" && got1 != "f2") || (got2 != "f1" && got2 != "f2") {
		t.Fatalf("RR returned %q, %q; expected alternating f1/f2", got1, got2)
	}

	// HA strategy picks first available highest-priority forwarder.
	gHA := newFwdrGroup("ha", []*Forwarder{f3, f1, f2}, &Strategy{Strategy: "ha"})
	if got := gHA.NextDialer("a:80").Addr(); got != "f1" {
		t.Fatalf("HA picked %q, want f1", got)
	}
	// Disable both priority-10 forwarders -> falls back to priority-5 f3.
	f1.Disable()
	f2.Disable()
	if got := gHA.NextDialer("a:80").Addr(); got != "f3" || gHA.Priority() != 5 {
		t.Fatalf("HA failover picked %q (pri=%d), want f3 (pri=5)", got, gHA.Priority())
	}
	// Re-enabling f2 preempts f3.
	f2.Enable()
	if got := gHA.NextDialer("a:80").Addr(); got != "f2" || gHA.Priority() != 10 {
		t.Fatalf("HA recovery picked %q (pri=%d), want f2 (pri=10)", got, gHA.Priority())
	}
	// Disabling all falls back across fwdrs and sets priority to 0.
	f2.Disable()
	f3.Disable()
	if gHA.Priority() != 0 {
		t.Fatalf("Priority with none available = %d, want 0", gHA.Priority())
	}
	if d := gHA.NextDialer("a:80"); d == nil {
		t.Fatal("NextDialer returned nil when all disabled")
	}

	// LHA strategy with tolerance.
	l1 := makeForwarder("l1", 10, true, 100*int64(time.Millisecond))
	l2 := makeForwarder("l2", 10, true, 70*int64(time.Millisecond))
	gLHA := newFwdrGroup("lha", []*Forwarder{l1, l2}, &Strategy{Strategy: "lha", CheckTolerance: 50, CheckLatencySamples: 4})
	if got := gLHA.NextDialer("a:80").Addr(); got != "l1" {
		t.Fatalf("LHA within tolerance picked %q, want l1", got)
	}
	gLHA.config.CheckTolerance = 10
	if got := gLHA.NextDialer("a:80").Addr(); got != "l2" {
		t.Fatalf("LHA outside tolerance picked %q, want l2", got)
	}

	// DH strategy consistency.
	d1 := makeForwarder("d1", 10, true, 0)
	d2 := makeForwarder("d2", 10, true, 0)
	gDH := newFwdrGroup("dh", []*Forwarder{d1, d2}, &Strategy{Strategy: "dh"})
	first := gDH.NextDialer("example.com:443").Addr()
	for range 5 {
		if got := gDH.NextDialer("example.com:443").Addr(); got != first {
			t.Fatalf("DH inconsistent for same dst: %q != %q", got, first)
		}
	}

	// Unknown strategy defaults to RR without panic.
	gUnknown := newFwdrGroup("unk", []*Forwarder{makeForwarder("u1", 1, true, 0), makeForwarder("u2", 1, true, 0)}, &Strategy{Strategy: "bogus"})
	if gUnknown.NextDialer("x:1") == nil {
		t.Fatal("unknown strategy NextDialer returned nil")
	}

	// setLatency moving average.
	latF := makeForwarder("lat", 1, true, 100*int64(time.Millisecond))
	gRR.setLatency(latF, 20*time.Millisecond)
	if want := int64(80 * time.Millisecond); latF.Latency() != want {
		t.Fatalf("Latency = %d, want %d", latF.Latency(), want)
	}

	// Check() safe no-op branches (does not spawn goroutines).
	newFwdrGroup("single", []*Forwarder{makeForwarder("s1", 1, true, 0)}, &Strategy{Check: "tcp://1.2.3.4:80"}).Check()
	gDisabled := newFwdrGroup("dis", []*Forwarder{makeForwarder("x1", 1, true, 0), makeForwarder("x2", 1, true, 0)}, &Strategy{Check: "disable"})
	gDisabled.Check()
	gBadParse := newFwdrGroup("bad", []*Forwarder{makeForwarder("y1", 1, true, 0), makeForwarder("y2", 1, true, 0)}, &Strategy{Check: "://bad"})
	gBadParse.Check()

	// Group Dial & DialUDP delegation.
	fMock := &Forwarder{Dialer: &mockDialer{
		addr: "MOCK",
		dialFn: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			s.Close()
			return c, nil
		},
	}, addr: "MOCK"}
	gDial := newFwdrGroup("dial", []*Forwarder{fMock}, &Strategy{})
	c, nd, err := gDial.Dial("tcp", "1.2.3.4:80")
	if err != nil || nd != fMock {
		t.Fatalf("Group Dial = %v, %v", nd, err)
	}
	c.Close()
	if _, _, err := gDial.DialUDP("udp", "1.2.3.4:53"); !errors.Is(err, proxy.ErrNotSupported) {
		t.Fatalf("Group DialUDP = %v, want ErrNotSupported", err)
	}
}

func TestCheckers(t *testing.T) {
	// tcpChecker default port + success + failure.
	tc := newTcpChecker("example.com", time.Second)
	if tc.addr != "example.com:80" {
		t.Fatalf("tcpChecker default addr = %q, want example.com:80", tc.addr)
	}
	okFwdr := &Forwarder{Dialer: &mockDialer{
		addr: "OK",
		dialFn: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			s.Close()
			return c, nil
		},
	}}
	if _, err := tc.Check(okFwdr); err != nil {
		t.Fatalf("tcpChecker Check error = %v", err)
	}
	errFwdr := &Forwarder{Dialer: &mockDialer{addr: "ERR"}}
	if _, err := tc.Check(errFwdr); err == nil {
		t.Fatal("tcpChecker succeeded on dial error")
	}

	// httpChecker default ports, match, mismatch, dial error, and TLS error.
	hc := newHttpChecker("example.com", "/health", "200 OK", time.Second, false)
	if hc.addr != "example.com:80" {
		t.Fatalf("httpChecker addr = %q, want example.com:80", hc.addr)
	}
	hcTLS := newHttpChecker("example.com", "/", "200", time.Second, true)
	if hcTLS.addr != "example.com:443" || hcTLS.tlsConfig == nil {
		t.Fatalf("httpChecker TLS config unexpected: addr=%q tls=%v", hcTLS.addr, hcTLS.tlsConfig)
	}

	serveHTTPResp := func(resp string) *Forwarder {
		return &Forwarder{Dialer: &mockDialer{
			addr: "HTTP",
			dialFn: func(network, addr string) (net.Conn, error) {
				c, s := net.Pipe()
				go func() {
					defer s.Close()
					buf := make([]byte, 512)
					_, _ = s.Read(buf)
					_, _ = s.Write([]byte(resp))
				}()
				return c, nil
			},
		}}
	}
	if _, err := hc.Check(serveHTTPResp("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")); err != nil {
		t.Fatalf("httpChecker valid response failed: %v", err)
	}
	if _, err := hc.Check(serveHTTPResp("HTTP/1.1 503 Service Unavailable\r\n\r\n")); err == nil {
		t.Fatal("httpChecker accepted non-matching response")
	}
	if _, err := hc.Check(errFwdr); err == nil {
		t.Fatal("httpChecker succeeded on dial error")
	}
	// timeout == 0 fails elapsed > c.timeout check.
	hcZero := newHttpChecker("example.com:80", "/", "200", 0, false)
	if _, err := hcZero.Check(serveHTTPResp("HTTP/1.1 200 OK\r\n\r\n")); err == nil {
		t.Fatal("httpChecker with 0 timeout unexpectedly succeeded")
	}

	// TLS handshake against self-signed server without custom CAs fails verification cleanly.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsSrvFwdr := &Forwarder{Dialer: &mockDialer{
		addr: "TLS",
		dialFn: func(network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				tc := tls.Server(s, &tls.Config{
					Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
				})
				_ = tc.Handshake()
				tc.Close()
			}()
			return c, nil
		},
	}}
	if _, err := hcTLS.Check(tlsSrvFwdr); err == nil {
		t.Fatal("httpChecker TLS succeeded for untrusted cert")
	}

	// fileChecker on Unix.
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		okScript := filepath.Join(dir, "ok.sh")
		failScript := filepath.Join(dir, "fail.sh")
		if err := os.WriteFile(okScript, []byte("#!/bin/sh\ntest \"$FORWARDER_ADDR\" = \"MOCK\" && test \"$FORWARDER_URL\" = \"mock://1\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(failScript, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		f := &Forwarder{addr: "MOCK", url: "mock://1"}
		if _, err := newFileChecker(okScript).Check(f); err != nil {
			t.Fatalf("fileChecker ok script error = %v", err)
		}
		if _, err := newFileChecker(failScript).Check(f); err == nil {
			t.Fatal("fileChecker fail script succeeded")
		}
	}
}

func TestProxyRoutingAndRecord(t *testing.T) {
	rules := []*Config{
		{
			RulePath: "sub.rule",
			Domain:   []string{"api.example.com"},
			IP:       []string{"1.1.1.1", "not-an-ip"},
			CIDR:     []string{"10.1.0.0/16", "bad-cidr"},
		},
		{
			RulePath: "parent.rule",
			Domain:   []string{"Example.COM."},
		},
	}

	p := NewProxy([]string{"direct://"}, &Strategy{Strategy: "rr"}, rules)

	if got := p.findDialer("no-port").name; got != "main" {
		t.Fatalf("findDialer(no-port) = %q, want main", got)
	}
	if got := p.findDialer("direct:443").name; got != "." {
		t.Fatalf("findDialer(direct) name = %q, want .", got)
	}
	if got := p.findDialer("API.EXAMPLE.COM.:443").name; got != "sub" {
		t.Fatalf("findDialer(sub domain) = %q, want sub", got)
	}
	if got := p.findDialer("www.example.com:443").name; got != "parent" {
		t.Fatalf("findDialer(parent domain) = %q, want parent", got)
	}
	if got := p.NextDialer("10.1.2.3:80").Addr(); got != "DIRECT" {
		t.Fatalf("NextDialer = %q, want DIRECT", got)
	}
	if _, _, err := p.Dial("tcp", "invalid-addr"); err == nil {
		t.Fatal("Proxy.Dial succeeded on invalid addr")
	}
	if pc, _, err := p.DialUDP("udp", "1.1.1.1:53"); err != nil {
		t.Fatalf("Proxy.DialUDP error = %v", err)
	} else {
		pc.Close()
	}

	f := makeForwarder("rec", 1, true, 0)
	f.SetMaxFailures(1)
	p.Record(f, false)
	if f.Enabled() {
		t.Fatal("Record(false) did not disable forwarder at maxfailures=1")
	}
	p.Record(f, true)
	if !f.Enabled() {
		t.Fatal("Record(true) did not re-enable forwarder")
	}

	// Unmatched domain in AddDomainIP does not panic or add.
	if err := p.AddDomainIP("unmatched.test", p.cidrs[0].prefix.Addr()); err != nil {
		t.Fatal(err)
	}

	// Single-forwarder Check() is a safe no-op.
	p.Check()
	if !strings.Contains(p.main.name, "main") {
		t.Fatalf("unexpected main group name: %q", p.main.name)
	}
}
