package pool

import (
	"bytes"
	"io"
	"runtime/debug"
	"strings"
	"testing"
)

func TestBuffer(t *testing.T) {
	buf := GetBuffer(8)
	copy(buf, "ff")
	if string(buf[:2]) != "ff" {
		t.Fatal("expect copy result is ff, but not")
	}

	// Disable GC to test re-acquire the same data
	gc := debug.SetGCPercent(-1)

	PutBuffer(buf)

	newBuf := GetBuffer(7)
	if &newBuf[0] != &buf[0] {
		t.Fatal("expect newBuf and buf to be the same array")
	}
	if string(newBuf[:2]) != "ff" {
		t.Fatal("expect the newBuf is the buf, but not")
	}

	// Re-enable GC
	debug.SetGCPercent(gc)
}

func BenchmarkBuffer(b *testing.B) {
	b.Run("Run.N", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			b := GetBuffer(i % 65536)
			PutBuffer(b)
		}
	})

	b.Run("Run.Parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			i := 1
			for pb.Next() {
				bs := GetBuffer(i % 65536)
				i++
				PutBuffer(bs)
			}
		})
	})
}

func TestBufferBoundaries(t *testing.T) {
	if b := GetBuffer(0); len(b) != 0 {
		t.Fatalf("GetBuffer(0) len = %d, want 0", len(b))
	}
	if b := GetBuffer(maxsize + 1); len(b) != maxsize+1 {
		t.Fatalf("GetBuffer(maxsize+1) len = %d, want %d", len(b), maxsize+1)
	}

	for _, tc := range []struct {
		size    int
		wantCap int
	}{
		{1, 1},
		{2, 2},
		{3, 4},
		{4, 4},
		{5, 8},
		{65535, 65536},
		{65536, 65536},
	} {
		b := GetBuffer(tc.size)
		if len(b) != tc.size || cap(b) != tc.wantCap {
			t.Fatalf("GetBuffer(%d): len=%d cap=%d, want cap=%d", tc.size, len(b), cap(b), tc.wantCap)
		}
		PutBuffer(b)
	}

	// Nil and non-power-of-two slices should be safely ignored.
	PutBuffer(nil)
	PutBuffer(make([]byte, 3))
	PutBuffer(make([]byte, maxsize+1))
}

func TestBufReaderPool(t *testing.T) {
	gc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(gc)

	br := GetBufReader(strings.NewReader("first-payload"))
	line, err := br.ReadString('-')
	if err != nil || line != "first-" {
		t.Fatalf("ReadString = %q, %v", line, err)
	}
	PutBufReader(br)

	br2 := GetBufReader(strings.NewReader("second"))
	got, err := io.ReadAll(br2)
	if err != nil || string(got) != "second" {
		t.Fatalf("ReadAll after reuse = %q, %v", got, err)
	}
	PutBufReader(br2)
}

func TestBytesBufferPool(t *testing.T) {
	gc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(gc)

	buf := GetBytesBuffer()
	buf.WriteString("hello")
	PutBytesBuffer(buf)

	buf2 := GetBytesBuffer()
	if buf2.Len() != 0 {
		t.Fatalf("reused bytes.Buffer not reset, len = %d", buf2.Len())
	}
	PutBytesBuffer(buf2)

	large := bytes.NewBuffer(make([]byte, 0, (64<<10)+1))
	large.WriteString("keep")
	PutBytesBuffer(large)
	if large.Len() != 4 {
		t.Fatalf("oversized bytes.Buffer was unexpectedly reset")
	}
}
