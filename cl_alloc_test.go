package smb_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	fssmb "github.com/go-filesystems/smb"
)

// The client engine's allocation cost against this repository's own server, on
// the default (signed and encrypted) channel. The fractal measurement against
// previous foreign client (v0.1.1, removed in v0.22.0) found 1x the payload
// allocated per bulk read (a new frame per READ), 3x per bulk write (the
// request, a copy to put a header in front of it and the sealed copy) and ~160
// allocations per small file against that client's 32.
//
// The server runs in a child process (this test binary, re-executed), so the
// heap counters of this one are the client's alone.

const allocChildEnv = "SMB_ALLOC_SERVER"

// TestAllocServerChild is the server side: it only runs when the parent
// started it, serves until its stdin closes, and tells the address on stdout.
func TestAllocServerChild(t *testing.T) {
	if os.Getenv(allocChildEnv) == "" {
		t.Skip("started by the allocation tests")
	}
	addr, srv := serve(t)
	fs := newMemFS(false)
	if err := fs.WriteFile("/big.bin", bytes.Repeat([]byte("0123456789abcdef"), (32<<20)/16), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteFile("/s.bin", bytes.Repeat([]byte("s"), 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := srv.Share("disk", fs); err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("ADDR " + addr + "\n")
	io.Copy(io.Discard, os.Stdin)
}

func allocShare(t *testing.T) (*fssmb.ClientShare, context.Context) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAllocServerChild$", "-test.v")
	cmd.Env = append(os.Environ(), allocChildEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Wait() })
	addrCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if a, ok := strings.CutPrefix(sc.Text(), "ADDR "); ok {
				addrCh <- a
				break
			}
		}
		io.Copy(io.Discard, out)
	}()
	var addr string
	select {
	case addr = <-addrCh:
	case <-time.After(30 * time.Second):
		t.Fatal("the server child did not say where it listens")
	}
	c, err := clDial(t, addr, "alice", "hunter2", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sh, err := c.Mount(ctx, "disk")
	if err != nil {
		t.Fatal(err)
	}
	return sh, ctx
}

// perOp is the heap bytes and allocations f costs, averaged over n calls after
// one that warms the freelists.
func perOp(n int, f func()) (bytes, mallocs float64) {
	f()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for range n {
		f()
	}
	runtime.ReadMemStats(&m1)
	return float64(m1.TotalAlloc-m0.TotalAlloc) / float64(n), float64(m1.Mallocs-m0.Mallocs) / float64(n)
}

func TestClientBulkReadAllocatesNoPayload(t *testing.T) {
	const size = 32 << 20
	sh, ctx := allocShare(t)
	b, m := perOp(4, func() {
		f, err := sh.Open(ctx, "big.bin")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if n, err := io.Copy(io.Discard, f); err != nil || n != size {
			t.Fatal(n, err)
		}
	})
	t.Logf("read %d MiB: %.0f bytes, %.0f allocations", size>>20, b, m)
	// 1x the payload before: a frame per READ
	if b > size/8 {
		t.Fatalf("a bulk read allocated %.0f bytes for %d bytes of payload", b, size)
	}
}

func TestClientBulkWriteAllocatesNoPayload(t *testing.T) {
	const size = 32 << 20
	sh, ctx := allocShare(t)
	data := bytes.Repeat([]byte("0123456789abcdef"), size/16)
	b, m := perOp(4, func() {
		if err := sh.WriteFile(ctx, "w.bin", data); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("write %d MiB: %.0f bytes, %.0f allocations", size>>20, b, m)
	// 3x the payload before: the request, a copy of it, the sealed copy
	if b > size/8 {
		t.Fatalf("a bulk write allocated %.0f bytes for %d bytes of payload", b, size)
	}
}

// A small file is CREATE, one READ and CLOSE; on the client's side a handful of
// allocations. Not a READ per 512 bytes of io.ReadAll's first buffer, nor a
// goroutine and three slices per Read.
func TestClientSmallFileReadAllocations(t *testing.T) {
	sh, ctx := allocShare(t)
	b, m := perOp(200, func() {
		f, err := sh.Open(ctx, "s.bin")
		if err != nil {
			t.Fatal(err)
		}
		d, err := io.ReadAll(f)
		if err != nil || len(d) != 4096 {
			t.Fatal(len(d), err)
		}
		f.Close()
	})
	t.Logf("a 4 KiB file: %.0f bytes, %.1f allocations", b, m)
	if m > smallFileBudget && !raceOn {
		t.Fatalf("a 4 KiB file cost %.1f allocations, budget %d", m, smallFileBudget)
	}
}

// smallFileBudget is the client's cost of reading a 4 KiB file with
// Open+io.ReadAll (the removed foreign client's ReadFile: ~32).
const smallFileBudget = 25
