//go:build !noquic

package smb_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	fssmb "github.com/go-filesystems/smb"
)

// The same server, the same client, the same share over TCP and over QUIC.
// Run interleaved on one core:
//
//	go test -run '^$' -bench 'Transport' -benchmem -cpu 1 -count 8 .
//
// Over TCP a read of 1 MiB is one multi-credit request; over QUIC
// [MS-SMB2] 3.3.5.4 forbids multi-credit, so it is sixteen 64 KiB requests.
func benchMount(b testing.TB, quicT bool) (*ownShare, func()) {
	b.Helper()
	fs := newMemFS(true)
	fs.WriteFile("/big.bin", bytes.Repeat([]byte("0123456789abcdef"), 1<<20/16), 0o644)
	var sh *ownShare
	var done func()
	if quicT {
		f := startQUIC(b, nil)
		if err := f.srv.Share("data", fs); err != nil {
			b.Fatal(err)
		}
		var err error
		sh, done, err = f.mountOver(b, f.clientConf(nil))
		if err != nil {
			b.Fatal(err)
		}
		return sh, done
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := fssmb.New()
	srv.AddUser("alice", "hunter2")
	if err := srv.Share("data", fs); err != nil {
		b.Fatal(err)
	}
	go srv.Serve(ln)
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	s, err := fssmb.ClientDial(ctx, nc, fssmb.ClientOptions{User: "alice", Password: "hunter2", Host: "127.0.0.1", AllowUnencrypted: true})
	if err != nil {
		b.Fatal(err)
	}
	cs, err := s.Mount(ctx, "data")
	if err != nil {
		b.Fatal(err)
	}
	sh = &ownShare{cs, ctx}
	return sh, func() { cs.Close(ctx); s.Logoff(ctx); cancel(); srv.Close() }
}

func BenchmarkTransportRead1MiB(b *testing.B) {
	for _, tr := range []struct {
		name string
		quic bool
	}{{"tcp", false}, {"quic", true}} {
		b.Run(tr.name, func(b *testing.B) {
			sh, done := benchMount(b, tr.quic)
			defer done()
			b.SetBytes(1 << 20)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f, err := sh.Open("big.bin")
				if err != nil {
					b.Fatal(err)
				}
				if _, err := io.Copy(io.Discard, f); err != nil {
					b.Fatal(err)
				}
				f.Close()
			}
		})
	}
}

func BenchmarkTransportWrite1MiB(b *testing.B) {
	payload := bytes.Repeat([]byte("w"), 1<<20)
	for _, tr := range []struct {
		name string
		quic bool
	}{{"tcp", false}, {"quic", true}} {
		b.Run(tr.name, func(b *testing.B) {
			sh, done := benchMount(b, tr.quic)
			defer done()
			b.SetBytes(1 << 20)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := sh.WriteFile("w.bin", payload, 0o644); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkTransportStat(b *testing.B) {
	for _, tr := range []struct {
		name string
		quic bool
	}{{"tcp", false}, {"quic", true}} {
		b.Run(tr.name, func(b *testing.B) {
			sh, done := benchMount(b, tr.quic)
			defer done()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := sh.Stat("big.bin"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestQUICAllocBudget pins what a 1 MiB read costs in allocations. Measured
// 2026-11-23 (#78): about 3.8k on linux/arm64 and 9.3k on darwin/arm64, against
// 75 over TCP. Almost all of it is per UDP packet inside quic-go and
// golang.org/x/net/internal/socket (parseInetAddr, sockaddrToAddr, the stream
// frame appended per packet), about 820 packets per MiB; this package's own
// share is under 5 %. The budget is the measured darwin figure with 40 % of
// headroom, so the code in this package cannot double the cost unseen, and
// the TCP path must stay a small constant.
func TestQUICAllocBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("allocation budget: skipped in -short")
	}
	for _, c := range []struct {
		name   string
		quic   bool
		budget float64
	}{{"tcp", false, 300}, {"quic", true, 13000}} { // tcp: 233 measured with the in-house client on 2026-11-29 (it was 75 with the foreign client this budget was set against)
		sh, done := benchMount(t, c.quic)
		got := testing.AllocsPerRun(5, func() {
			f, err := sh.Open("big.bin")
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := io.Copy(io.Discard, f); err != nil {
				t.Error(err)
			}
			f.Close()
		})
		done()
		t.Logf("%s: %.0f allocs per 1 MiB read (budget %.0f)", c.name, got, c.budget)
		if got > c.budget {
			t.Errorf("%s: %.0f allocs per 1 MiB read, budget %.0f", c.name, got, c.budget)
		}
	}
}
