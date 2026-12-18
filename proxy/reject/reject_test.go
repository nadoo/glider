package reject

import (
	"testing"

	"github.com/nadoo/glider/proxy"
)

func TestReject(t *testing.T) {
	r, err := NewReject("reject://", nil)
	if err != nil {
		t.Fatalf("NewReject error = %v", err)
	}
	if r.Addr() != "REJECT" {
		t.Fatalf("Addr() = %q, want REJECT", r.Addr())
	}
	if _, err := r.Dial("tcp", "1.2.3.4:80"); err == nil || err.Error() != "REJECT" {
		t.Fatalf("Dial error = %v, want REJECT", err)
	}
	if _, err := r.DialUDP("udp", "1.2.3.4:53"); err == nil || err.Error() != "REJECT" {
		t.Fatalf("DialUDP error = %v, want REJECT", err)
	}

	d, err := NewRejectDialer("reject://", nil)
	if err != nil {
		t.Fatalf("NewRejectDialer error = %v", err)
	}
	if d.Addr() != "REJECT" {
		t.Fatalf("Dialer Addr() = %q, want REJECT", d.Addr())
	}

	fromReg, err := proxy.DialerFromURL("reject://", r)
	if err != nil || fromReg.Addr() != "REJECT" {
		t.Fatalf("DialerFromURL(reject) = %v, %v", fromReg, err)
	}
}
