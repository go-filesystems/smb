package smb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// The read-ahead, the buffer hand-over and the pipelined write of the engine,
// each guard of them held by a test that fails without it.

type errWriter struct {
	n   int // bytes it takes before failing, -1: all of them, with no error
	err error
}

func (w errWriter) Write(p []byte) (int, error) {
	if w.n < 0 {
		return len(p), nil
	}
	return min(w.n, len(p)), w.err
}

// A reply that is the whole answer is handed on in the frame it came in, not
// copied: data lies inside buf, past the headers.
func TestClientFetchHandsOnTheFrameOfAWholeAnswer(t *testing.T) {
	defer recovered(t)
	data := rdData(3000)
	f, _ := rdOpen(t, data, 0, 0)
	got, buf, err := f.fetch(ctx0, 0, 3000)
	if err != nil || !bytes.Equal(got, data) || cap(buf) == 0 {
		t.Fatalf("%d %v", len(got), err)
	}
	if &buf[:1][0] == &got[0] {
		t.Error("the whole answer was copied out of its frame")
	}
	putBuf(buf)
}

func TestClientReadOfNothingAsksNothing(t *testing.T) {
	defer recovered(t)
	f, reads := rdOpen(t, rdData(100), 0, 0)
	if n, err := f.Read(nil); n != 0 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if reads.Load() != 0 {
		t.Errorf("%d READs for an empty buffer", reads.Load())
	}
}

func TestClientReadOfAnEmptyFileCostsOneREAD(t *testing.T) {
	defer recovered(t)
	f, reads := rdOpen(t, nil, 0, 0)
	if n, err := f.Read(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Fatalf("%d %v", n, err)
	}
	if reads.Load() != 1 {
		t.Errorf("%d READs", reads.Load())
	}
}

// Short answers then a failure: the bytes that arrived come first, then the
// error, from Read and from WriteTo alike.
func TestClientReadAheadKeepsTheErrorBehindTheData(t *testing.T) {
	defer recovered(t)
	data := rdData(10000)
	var se *StatusError
	f, _ := rdOpen(t, data, 1000, 1500)
	got, err := io.ReadAll(f)
	if !errors.As(err, &se) || len(got) != 2000 || !bytes.Equal(got, data[:2000]) {
		t.Fatalf("Read: %d %v", len(got), err)
	}
	// a Read after that keeps saying so
	if n, err := f.Read(make([]byte, 5)); n != 0 || !errors.As(err, &se) {
		t.Errorf("after: %d %v", n, err)
	}

	g, reads := rdOpen(t, data, 1000, 1500)
	if n, err := g.Read(make([]byte, 10)); n != 10 || err != nil {
		t.Fatal(n, err)
	}
	before := reads.Load()
	var out bytes.Buffer
	n, err := g.WriteTo(&out)
	if !errors.As(err, &se) || n != 1990 || !bytes.Equal(out.Bytes(), data[10:2000]) {
		t.Fatalf("WriteTo: %d %v", n, err)
	}
	if reads.Load() != before {
		t.Errorf("WriteTo asked %d more READs after the end was known", reads.Load()-before)
	}
}

func TestClientWriteToAfterTheEndAsksNothing(t *testing.T) {
	defer recovered(t)
	data := rdData(5000)
	f, reads := rdOpen(t, data, 0, 0)
	if n, err := f.Read(make([]byte, 10)); n != 10 || err != nil {
		t.Fatal(n, err)
	}
	var out bytes.Buffer
	if n, err := f.WriteTo(&out); err != nil || n != 4990 || !bytes.Equal(out.Bytes(), data[10:]) {
		t.Fatalf("%d %v", n, err)
	}
	if reads.Load() != 1 {
		t.Errorf("%d READs", reads.Load())
	}
}

func TestClientWriteToReportsAFailedWriterOfTheReadAhead(t *testing.T) {
	defer recovered(t)
	boom := errors.New("boom")
	for name, w := range map[string]errWriter{
		"error":       {0, boom},
		"error, some": {7, boom},
	} {
		f, _ := rdOpen(t, rdData(5000), 0, 0)
		f.Read(make([]byte, 10))
		if _, err := f.WriteTo(w); err != boom {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a short write with no error
	f, _ := rdOpen(t, rdData(5000), 0, 0)
	f.Read(make([]byte, 10))
	if _, err := f.WriteTo(errWriter{7, nil}); err != io.ErrShortWrite {
		t.Errorf("short: %v", err)
	}
}

// WriteFile: pieces in flight land at their own offsets; a failing piece is
// the error; a server that takes no WRITE is refused (not looped on).
func TestClientWriteFilePipelinesPieces(t *testing.T) {
	defer recovered(t)
	data := rdData(7*(1<<16) + 123)
	var mu sync.Mutex
	got := make([]byte, len(data))
	var writes atomic.Int64
	_, s := newFake(t, func(r fkReq) (uint32, []byte) {
		switch r.cmd {
		case cmdCreate:
			return stOK, fkCreate(0x20, 0, 1)
		case cmdWrite:
			n := binary.LittleEndian.Uint32(r.body[4:])
			off := binary.LittleEndian.Uint64(r.body[8:])
			writes.Add(1)
			mu.Lock()
			copy(got[off:], r.body[48:48+n])
			mu.Unlock()
			return stOK, fkWrite(n)
		}
		return stOK, fkBody(60, 60)
	})
	if err := s.WriteFile(ctx0, "a", data); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%v", err)
	}
	if writes.Load() != 8 {
		t.Errorf("%d WRITEs", writes.Load())
	}

	_, s = newFake(t, func(r fkReq) (uint32, []byte) {
		switch r.cmd {
		case cmdCreate:
			return stOK, fkCreate(0x20, 0, 1)
		case cmdWrite:
			if binary.LittleEndian.Uint64(r.body[8:]) >= 2<<16 {
				return 0xC0000185, fkBody(9, 9)
			}
			return stOK, fkWrite(binary.LittleEndian.Uint32(r.body[4:]))
		}
		return stOK, fkBody(60, 60)
	})
	var se *StatusError
	if err := s.WriteFile(ctx0, "a", data); !errors.As(err, &se) || se.Status != 0xC0000185 {
		t.Errorf("a failing piece: %v", err)
	}
}

func TestClientWriteFileOnAServerThatTakesNoWrite(t *testing.T) {
	defer recovered(t)
	c, s := newFake(t, func(r fkReq) (uint32, []byte) {
		if r.cmd == cmdCreate {
			return stOK, fkCreate(0x20, 0, 1)
		}
		return stOK, fkBody(60, 60)
	})
	c.maxWrite = 0
	if err := s.WriteFile(ctx0, "a", []byte("x")); err == nil || !strings.Contains(err.Error(), "accepts no WRITE") {
		t.Errorf("%v", err)
	}
	if err := s.WriteFile(ctx0, "a", nil); err != nil {
		t.Errorf("an empty file: %v", err)
	}
}

// A file of up to one piece is written from the caller's goroutine: no
// context, channel, wait group or goroutine for the many small files.
func TestClientWriteFileOfOnePieceSpawnsNothing(t *testing.T) {
	_, s := newFake(t, func(r fkReq) (uint32, []byte) {
		switch r.cmd {
		case cmdCreate:
			return stOK, fkCreate(0x20, 0, 1)
		case cmdWrite:
			return stOK, fkWrite(binary.LittleEndian.Uint32(r.body[4:]))
		}
		return stOK, fkBody(60, 60)
	})
	one := make([]byte, 1<<16) // exactly maxWrite
	less := one[:len(one)-1]
	// The pipeline derives a cancellable context from the caller's, which asks
	// a context of ours for its Value; the direct path never does.
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	asks := func(d []byte) int64 {
		c := &countingCtx{Context: base}
		if err := s.WriteFile(c, "a", d); err != nil {
			t.Fatal(err)
		}
		return c.values.Load()
	}
	if n := asks(less); n != 0 {
		t.Errorf("a file of less than one piece derived a context (%d)", n)
	}
	if n := asks(one); n != 0 {
		t.Errorf("a file of exactly one piece derived a context (%d)", n)
	}
	if n := asks(make([]byte, 1<<16+1)); n == 0 {
		t.Error("two pieces were not pipelined")
	}
}

type countingCtx struct {
	context.Context
	values atomic.Int64
}

func (c *countingCtx) Value(k any) any {
	c.values.Add(1)
	return c.Context.Value(k)
}
