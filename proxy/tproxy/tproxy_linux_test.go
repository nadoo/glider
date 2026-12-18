//go:build linux

package tproxy

import (
	"net"
	"testing"

	"github.com/nadoo/glider/proxy"
)

type dummyProxy struct{}

func (dummyProxy) Dial(string, string) (net.Conn, proxy.Dialer, error) {
	return nil, nil, proxy.ErrNotSupported
}
func (dummyProxy) DialUDP(string, string) (net.PacketConn, proxy.UDPDialer, error) {
	return nil, nil, proxy.ErrNotSupported
}
func (dummyProxy) NextDialer(string) proxy.Dialer { return nil }
func (dummyProxy) Record(proxy.Dialer, bool)      {}

func TestTProxyConstructorsAndStubs(t *testing.T) {
	if _, err := NewTProxy("://bad", nil); err == nil {
		t.Fatal("NewTProxy succeeded with bad URL")
	}

	srv, err := NewTProxyServer("tproxy://:1083", dummyProxy{})
	if err != nil {
		t.Fatal(err)
	}
	tp := srv.(*TProxy)
	if tp.addr != ":1083" {
		t.Fatalf("addr = %q, want :1083", tp.addr)
	}

	tp.ListenAndServeTCP()
	c1, c2 := net.Pipe()
	c1.Close()
	c2.Close()
	tp.Serve(c1)
}
