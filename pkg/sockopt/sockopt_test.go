package sockopt

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

type fakeRawConn struct {
	err error
}

func (f fakeRawConn) Control(fn func(fd uintptr)) error {
	if f.err != nil {
		return f.err
	}
	fn(0)
	return nil
}

func (f fakeRawConn) Read(func(fd uintptr) bool) error  { return nil }
func (f fakeRawConn) Write(func(fd uintptr) bool) error { return nil }

func TestControlOptions(t *testing.T) {
	iface := &net.Interface{Index: 1, Name: "lo"}
	opt := &Options{}
	Bind(iface)(opt)
	ReuseAddr()(opt)
	if opt.bindIface != iface || !opt.reuseAddr {
		t.Fatalf("Options not applied: %+v", opt)
	}

	ctrl := Control(ReuseAddr())
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		if ctrl != nil {
			t.Fatalf("Control on %s = non-nil, want nil", runtime.GOOS)
		}
		return
	}
	if ctrl == nil {
		t.Fatal("Control returned nil on supported platform")
	}

	lc := net.ListenConfig{Control: ctrl}
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen with ReuseAddr failed: %v", err)
	}
	defer ln.Close()

	tcpLn := ln.(*net.TCPListener)
	raw, err := tcpLn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var reuseAddrVal, reusePortVal int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		reuseAddrVal, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR)
		if sockErr == nil {
			reusePortVal, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	if reuseAddrVal == 0 || reusePortVal == 0 {
		t.Fatalf("SO_REUSEADDR=%d SO_REUSEPORT=%d, want non-zero", reuseAddrVal, reusePortVal)
	}

	// Verify Control propagates RawConn.Control errors.
	wantErr := errors.New("control error")
	if err := ctrl("tcp4", "127.0.0.1:0", fakeRawConn{err: wantErr}); !errors.Is(err, wantErr) {
		t.Fatalf("ctrl error = %v, want %v", err, wantErr)
	}

	// Exercise Bind option with loopback interface if available.
	if ifaces, err := net.Interfaces(); err == nil {
		for i := range ifaces {
			if ifaces[i].Flags&net.FlagLoopback != 0 {
				bindCtrl := Control(Bind(&ifaces[i]), ReuseAddr())
				lcBind := net.ListenConfig{Control: bindCtrl}
				if l2, err := lcBind.Listen(context.Background(), "tcp4", "127.0.0.1:0"); err == nil {
					l2.Close()
				}
				break
			}
		}
	}

	var _ func(string, string, syscall.RawConn) error = Control()
}
