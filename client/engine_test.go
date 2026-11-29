package client

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	smb "github.com/go-filesystems/smb"
)

func engineServer(t *testing.T) Target {
	t.Helper()
	srv := smb.New()
	srv.AddUser("alice", "hunter2")
	m := newMemFS(true)
	if err := m.MkDir("/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.WriteFile("/f", []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := srv.Share("disk", m); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	tg, err := ParseUNC("//" + ln.Addr().String() + "/disk")
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

var alice = NTLM{Credentials{User: "alice", Password: "hunter2"}}

// Both engines answer every adapter call alike, errors included.
func TestEnginesAgreeThroughTheAdapters(t *testing.T) {
	tg := engineServer(t)
	for _, eng := range []Engine{EngineOwn, EngineGoSMB2} {
		t.Run(string(eng), func(t *testing.T) {
			s, err := Dial(context.Background(), tg, Options{Auth: alice, Engine: eng, Notify: func(string) {}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if _, err := s.Mount("nope"); err == nil {
				t.Error("mounting a missing share succeeded")
			} else if se := (*StepError)(nil); !errors.As(err, &se) || se.Step != StepTree {
				t.Errorf("mount error %v is not a StepTree error", err)
			}
			sh, err := s.Mount("disk")
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close()
			ctx := context.Background()
			m := sh.m

			ents, err := m.readDir(ctx, "", 100)
			if err != nil || len(ents) != 2 {
				t.Fatalf("readDir: %v, %v", ents, err)
			}
			if _, err := m.readDir(ctx, "missing", 100); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("readDir of a missing dir: %v", err)
			}
			if _, err := m.readDir(ctx, "", 1); !errors.Is(err, ErrTooMany) {
				t.Errorf("readDir over its bound: %v", err)
			}
			if fi, err := m.statfs(ctx, ""); err != nil || fi.Total == 0 {
				t.Errorf("statfs: %+v, %v", fi, err)
			}
			if _, err := m.statfs(ctx, "missing"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("statfs of a missing path: %v", err)
			}
			if n, dir, err := m.stat(ctx, "f"); err != nil || n != 5 || dir {
				t.Errorf("stat f: %d %v %v", n, dir, err)
			}
			if _, dir, err := m.stat(ctx, "d"); err != nil || !dir {
				t.Errorf("stat d: %v %v", dir, err)
			}
			if _, _, err := m.stat(ctx, "missing"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("stat of a missing path: %v", err)
			}
			if err := m.writeFile(ctx, "w", []byte("data")); err != nil {
				t.Fatalf("writeFile: %v", err)
			}
			if err := m.writeFile(ctx, "missing/w", []byte("data")); err == nil {
				t.Error("writeFile into a missing directory succeeded")
			}
			f, err := m.open(ctx, "w")
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(f)
			f.Close()
			if err != nil || string(b) != "data" {
				t.Errorf("read back %q, %v", b, err)
			}
			if f, err := m.open(ctx, "missing"); err == nil || f != nil {
				t.Errorf("open of a missing file: %v, %v", f, err)
			}
			if err := m.remove(ctx, "w"); err != nil {
				t.Fatal(err)
			}
			if err := m.remove(ctx, "w"); err == nil {
				t.Error("removing a removed file succeeded")
			}
		})
	}
}

// Credentials are judged before any connection is made.
func TestDialRefusesBeforeConnecting(t *testing.T) {
	tg := Target{Host: "127.0.0.1", Port: "1", Share: "s"}
	for _, c := range []struct {
		name string
		o    Options
		want string
	}{
		{"own, initiator fails", Options{Auth: failAuth{}}, "no initiator"},
		{"own, no user", Options{Auth: NTLM{}}, "no user name"},
		{"go-smb2, initiator fails", Options{Auth: failAuth{}, Engine: EngineGoSMB2, Notify: func(string) {}}, "no initiator"},
	} {
		_, err := Dial(context.Background(), tg, c.o)
		var se *StepError
		if !errors.As(err, &se) || se.Step != StepAuth || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a StepAuth error containing %q", c.name, err, c.want)
		}
	}
}

// A wrong password is a StepAuth error on both engines.
func TestWrongPasswordIsStepAuth(t *testing.T) {
	tg := engineServer(t)
	for _, eng := range []Engine{EngineOwn, EngineGoSMB2} {
		_, err := Dial(context.Background(), tg, Options{Auth: NTLM{Credentials{User: "alice", Password: "wrong"}}, Engine: eng, Notify: func(string) {}})
		var se *StepError
		if !errors.As(err, &se) || se.Step != StepAuth {
			t.Errorf("engine %q: %v, want a StepAuth error", eng, err)
		}
	}
}

func TestNoAuthenticatorAndUnknownEngineAreNamed(t *testing.T) {
	tg := Target{Host: "127.0.0.1", Port: "1", Share: "s"}
	if _, err := Dial(context.Background(), tg, Options{}); err == nil || !strings.Contains(err.Error(), "no authenticator") {
		t.Errorf("no authenticator: %v", err)
	}
	if _, err := Dial(context.Background(), tg, Options{Auth: alice, Engine: "nope"}); err == nil || !strings.Contains(err.Error(), "unknown engine") {
		t.Errorf("unknown engine: %v", err)
	}
}

// The notice goes to Notify when set, and to stderr otherwise.
func TestNoticeGoesToNotifyOrStderr(t *testing.T) {
	var got []string
	Options{Notify: func(m string) { got = append(got, m) }}.notice("x")
	if len(got) != 1 || got[0] != "x" {
		t.Errorf("Notify got %q", got)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	Options{}.notice("to stderr")
	os.Stderr = old
	w.Close()
	b, _ := io.ReadAll(r)
	if string(b) != "to stderr\n" {
		t.Errorf("stderr got %q", b)
	}
}
