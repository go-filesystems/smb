package client

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type failAuth struct{}

func (failAuth) Initiator(string) (Initiator, error) { return nil, errors.New("no initiator") }

func TestNTLMNeedsAUser(t *testing.T) {
	if _, err := (NTLM{}).Initiator("h"); err == nil {
		t.Fatal("an empty user name was accepted")
	}
	// NTLM is driven by the engine from its Credentials: asking it for a GSS
	// initiator is an error that says so, not a nil initiator.
	if _, err := (NTLM{Credentials{User: "u"}}).Initiator("h"); err == nil || !strings.Contains(err.Error(), "no GSS initiator") {
		t.Fatalf("NTLM.Initiator = %v, want the no-GSS-initiator error", err)
	}
}

func TestDialStepsOfFailure(t *testing.T) {
	tg := Target{Host: "h", Port: "1", Share: "s"}
	cases := []struct {
		name string
		o    Options
		step Step
	}{
		{"no authenticator", Options{}, StepAuth},
		{"authenticator fails", Options{Auth: failAuth{}}, StepAuth},
		{"dial fails", Options{Auth: NTLM{Credentials{User: "u"}}, DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("refused")
		}}, StepConnect},
	}
	for _, c := range cases {
		_, err := Dial(context.Background(), tg, c.o)
		var se *StepError
		if !errors.As(err, &se) || se.Step != c.step {
			t.Errorf("%s: got %v, want step %s", c.name, err, c.step)
		}
	}
}

func TestParseUNCEmptyHost(t *testing.T) {
	for _, s := range []string{"//:445/share", "//[]/share", "//host:/share"} {
		if _, err := ParseUNC(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestCredentialsFileNotRegular(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	if _, err := LoadCredentialsFile(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a directory: %v", err)
	}
	if _, err := LoadCredentialsFile(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("a missing file was read")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte("username=u\npassword="+strings.Repeat("x", maxCredentialsFile)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentialsFile(big); err == nil {
		t.Fatal("an oversized file was read")
	}
	ok := filepath.Join(dir, "ok")
	if err := os.WriteFile(ok, []byte("username=u\npassword=p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCredentialsFile(ok)
	if err != nil || c.User != "u" || c.Password != "p" {
		t.Fatalf("%v %v", c, err)
	}
}

func TestSystemdCredentialRefusals(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b"} {
		if _, err := loadSystemdCredential(n, dir); err == nil || !strings.Contains(err.Error(), "plain file name") {
			t.Errorf("%q: %v", n, err)
		}
	}
	if _, err := loadSystemdCredential("x", ""); err == nil || !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
		t.Errorf("no directory: %v", err)
	}
}

func TestParseCredentialsNeedsEquals(t *testing.T) {
	if _, err := ParseCredentials([]byte("username=u\nnonsense\n")); err == nil || !strings.Contains(err.Error(), "key=value") {
		t.Fatalf("%v", err)
	}
	if _, err := ParseCredentials([]byte("password=p\n")); err == nil {
		t.Fatal("no username accepted")
	}
}

func TestAddSatSaturates(t *testing.T) {
	if got := addSat(math.MaxInt64-1, 5); got != math.MaxInt64 {
		t.Fatalf("got %d", got)
	}
	if got := addSat(math.MaxInt64, 1); got != math.MaxInt64 {
		t.Fatalf("got %d", got)
	}
	if got := addSat(math.MaxInt64-5, 5); got != math.MaxInt64 {
		t.Fatalf("got %d", got)
	}
	if got := addSat(3, 4); got != 7 {
		t.Fatalf("got %d", got)
	}
	if got := addSat(3, -4); got != -1 {
		t.Fatalf("got %d", got)
	}
}

var errBoom = errors.New("boom")

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBoom }

func TestVerifyProbe(t *testing.T) {
	want := []byte("abcdef")
	open := func(r io.Reader) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(r), nil }
	}
	if err := verifyProbe(open(strings.NewReader("abcdef")), want, 100); err != nil {
		t.Fatal(err)
	}
	if err := verifyProbe(func() (io.ReadCloser, error) { return nil, errBoom }, want, 100); !errors.Is(err, errBoom) {
		t.Errorf("open error: %v", err)
	}
	if err := verifyProbe(open(errReader{}), want, 100); !errors.Is(err, errBoom) {
		t.Errorf("read error: %v", err)
	}
	if err := verifyProbe(open(strings.NewReader("abcdeX")), want, 100); err == nil || errors.Is(err, errBoom) {
		t.Errorf("differing data: %v", err)
	}
	// The bound: a server sending more than max bytes is cut at max.
	if err := verifyProbe(open(strings.NewReader("abcdefgh")), want, 6); err != nil {
		t.Errorf("cut at max: %v", err)
	}
	if err := verifyProbe(open(strings.NewReader("abcdefgh")), want, 8); err == nil {
		t.Error("longer than written accepted")
	}
}

func TestRemoveProbe(t *testing.T) {
	gone := func() error { return os.ErrNotExist }
	if err := removeProbe("p", func() error { return nil }, gone); err != nil {
		t.Fatal(err)
	}
	if err := removeProbe("p", func() error { return errBoom }, gone); !errors.Is(err, errBoom) {
		t.Errorf("remove error: %v", err)
	}
	if err := removeProbe("p", func() error { return nil }, func() error { return nil }); err == nil || !strings.Contains(err.Error(), "still there") {
		t.Errorf("kept file: %v", err)
	}
	if err := removeProbe("p", func() error { return nil }, func() error { return errBoom }); err == nil {
		t.Error("an unreadable stat counted as gone")
	}
}
