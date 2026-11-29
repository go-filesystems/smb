package smb_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	fssmb "github.com/go-filesystems/smb"
)

// lockedBuffer is a log sink the server's goroutines and the test may both use.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Encryption, with the in-house client: it offers every cipher it has
// (AES-128-CCM and AES-128-GCM, and the 256-bit ones), encrypts what the
// server's TREE_CONNECT or SESSION_SETUP says to, and decrypts and
// authenticates what the server sends -- so a share that is read and written
// through it proves both directions and both derived keys against an
// implementation of the same specification that does not share the server's
// code. The client speaks SMB 3.1.1 only (v0.22.0: the foreign client,
// which spoke 3.0 and 3.0.2 as well, is gone), so those dialects are covered by
// the server-side tests of encrypt_test.go only.
func TestEncryptedSessions(t *testing.T) {
	body := bytes.Repeat([]byte("encrypted through the share "), 20000) // 560 kB: multi-credit, several frames
	for _, tc := range []struct {
		name   string
		global bool // Server.EncryptData; otherwise RequireEncryption on the share
		opt    func(fssmb.ClientOptions) fssmb.ClientOptions
		cipher string
	}{
		{"3.1.1, share", false, nil, "AES-128-"},
		{"3.1.1, whole server", true, nil, "AES-128-"},
		{"3.1.1, AES-128 only, share", false, fssmb.OfferAES128, "AES-128-"},
		{"3.1.1, AES-256 only, share", false, fssmb.OfferAES256, "AES-256-"},
		{"3.1.1, AES-256 only, whole server", true, fssmb.OfferAES256, "AES-256-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, srv := serve(t)
			var log lockedBuffer
			srv.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
			srv.EncryptData = tc.global
			mem := newMemFS(true)
			var opts []fssmb.ShareOption
			if !tc.global {
				opts = append(opts, fssmb.RequireEncryption())
			}
			if err := srv.Share("disk", mem, opts...); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			o := fssmb.ClientOptions{User: "alice", Password: "hunter2"}
			if tc.opt != nil {
				o = tc.opt(o)
			}
			s, err := dialOwnOpts(ctx, addr, o)
			if err != nil {
				t.Fatalf("dialing: %v", err)
			}
			defer s.Logoff(ctx)
			fs, err := s.Mount(ctx, "disk")
			if err != nil {
				t.Fatalf("connecting to the share: %v", err)
			}
			defer fs.Close(ctx)
			if err := fs.WriteFile(ctx, "through.txt", body); err != nil {
				t.Fatalf("writing: %v", err)
			}
			got, err := readAll(ctx, fs, "through.txt")
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("reading back: %d bytes, %v", len(got), err)
			}
			if ents, err := fs.ReadDir(ctx, ""); err != nil || len(ents) != 1 {
				t.Errorf("listing: %v %v", ents, err)
			}
			logged := log.String()
			if !strings.Contains(logged, "smb first encrypted request") || !strings.Contains(logged, "cipher="+tc.cipher) {
				t.Errorf("the server did not log an encrypted request with %s:\n%s", tc.cipher, logged)
			}
			if strings.Contains(logged, "dialect=3.1.1") && !strings.Contains(logged, "cipher=AES-") {
				t.Errorf("a 3.1.1 session with no cipher:\n%s", logged)
			}
		})
	}
}

// The flag comes from the client's NEGOTIATE: the in-house client always
// requires signing, so the server must log a session that does (and signs
// everything, so every request is carried out). The other half of the old
// test, a client that does NOT require signing, got no session here: that
// client cannot be made with the in-house engine, which refuses to run
// unsigned.
func TestSigningRequiredComesFromTheClient(t *testing.T) {
	addr, srv := serve(t)
	var log lockedBuffer
	srv.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mem := newMemFS(true)
	mem.WriteFile("/a.txt", []byte("signed"), 0o644)
	if err := srv.Share("disk", mem); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := dialOwn(ctx, addr, "alice", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := s.Mount(ctx, "disk")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(ctx, fs, "a.txt"); err != nil || string(got) != "signed" {
		t.Errorf("reading: %q %v", got, err)
	}
	fs.Close(ctx)
	s.Logoff(ctx)
	if !strings.Contains(log.String(), "signing_required=true") {
		t.Errorf("the server logged %q", log.String())
	}
}

// The server can be the one that insists: with RequireSigning every session
// is held to signing (3.3.5.4) and one that signs works. (The old test also
// had a client that did not ask for signing and signed because the response
// said so; the in-house client always asks.)
func TestTheServerCanRequireSigning(t *testing.T) {
	addr, srv := serve(t)
	srv.RequireSigning = true
	var log lockedBuffer
	srv.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mem := newMemFS(true)
	mem.WriteFile("/a.txt", []byte("insisted"), 0o644)
	if err := srv.Share("disk", mem); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := dialOwn(ctx, addr, "alice", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := s.Mount(ctx, "disk")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(ctx, fs, "a.txt"); err != nil || string(got) != "insisted" {
		t.Errorf("reading: %q %v", got, err)
	}
	fs.Close(ctx)
	s.Logoff(ctx)
	if !strings.Contains(log.String(), "signing_required=true") {
		t.Errorf("the session is not held to signing: %s", log.String())
	}
}

// What a client NEGOTIATED, read from the server's side: a session logs its
// dialect and signing algorithm at Debug level. The in-house client checks the
// server's signature on the session setup that ends the exchange, so a 3.1.1
// session that logs is one whose pre-authentication hash and signing key both
// agreed with an independent implementation.
func TestWhatAClientNegotiated(t *testing.T) {
	addr, srv := serve(t)
	var log lockedBuffer
	srv.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if err := srv.Share("disk", stubFS{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := dialOwn(ctx, addr, "alice", "hunter2")
	if err != nil {
		t.Fatalf("dialing: %v", err)
	}
	defer s.Logoff(ctx)
	// A signed exchange after the handshake: the keys must agree for the
	// share to be reachable at all.
	fs, err := s.Mount(ctx, "disk")
	if err != nil {
		t.Fatalf("connecting to the share: %v", err)
	}
	defer fs.Close(ctx)
	// The in-house client offers AES-128-GMAC first (the foreign one offered
	// only CMAC), and the server logs what the client's offer led to.
	const want = "dialect=3.1.1 signing=AES-128-GMAC"
	if got := log.String(); !strings.Contains(got, want) {
		t.Errorf("the server logged %q, want it to contain %q", got, want)
	}
}
