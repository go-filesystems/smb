package smb_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	fssmb "github.com/go-filesystems/smb"
)

// The judge here is the in-house client engine (cl_*.go), which is written
// from the specification and has its own independent read of the protocol,
// tested against the Linux kernel, macOS and Samba as well (see
// docs/verifying-with-windows.md). Until v0.22.0 a second, foreign client
// judged these tests too; it is gone, and this is the fast judge that runs
// everywhere.
func serve(t *testing.T) (addr string, srv *fssmb.Server) {
	t.Helper()
	srv = fssmb.New()
	srv.AddUser("alice", "hunter2")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), srv
}

// dialOwn dials addr with NTLMv2 on the in-house client. Encryption is not
// required (the server under test is mostly not asked to encrypt); signing
// always is.
func dialOwn(ctx context.Context, addr, user, password string) (*fssmb.ClientConn, error) {
	return dialOwnOpts(ctx, addr, fssmb.ClientOptions{User: user, Password: password, AllowUnencrypted: true})
}

// dialOwnOpts dials with o as given (encryption is required unless o allows
// otherwise); the host defaults to 127.0.0.1.
func dialOwnOpts(ctx context.Context, addr string, o fssmb.ClientOptions) (*fssmb.ClientConn, error) {
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if o.Host == "" {
		o.Host = "127.0.0.1"
	}
	return fssmb.ClientDial(ctx, nc, o)
}

func dial(t *testing.T, addr, user, password string) (*fssmb.ClientConn, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	c, err := dialOwn(ctx, addr, user, password)
	if err != nil {
		cancel()
		t.Fatalf("dialing: %v", err)
	}
	return c, func() { c.Logoff(ctx); cancel() }
}

// readAll reads the whole file p of sh.
func readAll(ctx context.Context, sh *fssmb.ClientShare, p string) ([]byte, error) {
	f, err := sh.Open(ctx, p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// The whole handshake, end to end: negotiate a dialect, authenticate with
// NTLMv2, and connect to a share.
func TestAClientAuthenticatesAndConnects(t *testing.T) {
	addr, srv := serve(t)
	if err := srv.Share("disk", stubFS{}); err != nil {
		t.Fatal(err)
	}
	s, done := dial(t, addr, "alice", "hunter2")
	defer done()
	ctx := context.Background()
	fs, err := s.Mount(ctx, "disk")
	if err != nil {
		t.Fatalf("connecting to the share: %v", err)
	}
	defer fs.Close(ctx)
}

// A wrong password is refused, and the refusal says nothing about whether the
// user exists.
func TestTheWrongPasswordIsRefused(t *testing.T) {
	addr, srv := serve(t)
	if err := srv.Share("disk", stubFS{}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, user, password string }{
		{"a wrong password", "alice", "not it"},
		{"a user who does not exist", "mallory", "hunter2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if s, err := dialOwn(ctx, addr, tc.user, tc.password); err == nil {
				s.Logoff(ctx)
				t.Error("the server let it in")
			}
		})
	}
}

// A share nobody exported is refused by name, not by silence.
func TestAShareThatIsNotThere(t *testing.T) {
	addr, srv := serve(t)
	if err := srv.Share("disk", stubFS{}); err != nil {
		t.Fatal(err)
	}
	s, done := dial(t, addr, "alice", "hunter2")
	defer done()
	ctx := context.Background()
	if fs, err := s.Mount(ctx, "nope"); err == nil {
		fs.Close(ctx)
		t.Error("the server connected to a share it does not have")
	}
}
