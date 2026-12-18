//go:build linux

package redir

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

func TestRedirConstructorsAndServeNonTCP(t *testing.T) {
	if _, err := NewRedirProxy("://bad", nil, false); err == nil {
		t.Fatal("NewRedirProxy succeeded with bad URL")
	}

	s4, err := NewRedirServer("redir://:1081", dummyProxy{})
	if err != nil {
		t.Fatal(err)
	}
	if s4.(*RedirProxy).ipv6 || s4.(*RedirProxy).addr != ":1081" {
		t.Fatalf("unexpected redir4 config: %+v", s4)
	}

	s6, err := NewRedir6Server("redir6://:1082", dummyProxy{})
	if err != nil {
		t.Fatal(err)
	}
	if !s6.(*RedirProxy).ipv6 || s6.(*RedirProxy).addr != ":1082" {
		t.Fatalf("unexpected redir6 config: %+v", s6)
	}

	// Non-*net.TCPConn returns cleanly without panicking or dialing.
	c1, c2 := net.Pipe()
	c1.Close()
	s4.Serve(c2)
}
