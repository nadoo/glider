package log

import (
	"bytes"
	stdlog "log"
	"strings"
	"testing"
)

func TestLogOutputAndVerboseMode(t *testing.T) {
	origEnable := enable
	origFlags := stdlog.Flags()
	origWriter := stdlog.Writer()
	t.Cleanup(func() {
		enable = origEnable
		stdlog.SetFlags(origFlags)
		stdlog.SetOutput(origWriter)
	})

	var buf bytes.Buffer
	stdlog.SetOutput(&buf)

	Set(false, 0)
	F("hidden %d", 1)
	if buf.Len() != 0 {
		t.Fatalf("F logged when disabled: %q", buf.String())
	}

	Print("hello")
	Printf(" world %d", 2)
	if got := buf.String(); !strings.Contains(got, "hello") || !strings.Contains(got, "world 2") {
		t.Fatalf("Print/Printf output = %q", got)
	}

	buf.Reset()
	Set(true, stdlog.Lmsgprefix)
	if stdlog.Flags() != stdlog.Lmsgprefix {
		t.Fatalf("stdlog.Flags() = %d, want %d", stdlog.Flags(), stdlog.Lmsgprefix)
	}
	F("visible %s", "ok")
	if got := buf.String(); !strings.Contains(got, "visible ok") {
		t.Fatalf("F output when enabled = %q", got)
	}
}
