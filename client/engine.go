package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	smb "github.com/go-filesystems/smb"
)

// Engine names the protocol engine a Session runs on. There is one: the
// in-house engine. The go-smb2 engine was removed in v0.22.0.
type Engine string

const (
	// EngineOwn is this module's in-house SMB 3.1.1 engine (cl_*.go). It is
	// the only engine and the default.
	EngineOwn Engine = "own"
)

// ParseEngine reads an engine name; the empty string is the default. The
// name "go-smb2" gets a clear error: that engine was removed in v0.22.0.
func ParseEngine(s string) (Engine, error) {
	switch s {
	case "", string(EngineOwn):
		return EngineOwn, nil
	case "go-smb2":
		return "", errors.New("the go-smb2 engine was removed in v0.22.0; the in-house engine is the only one (drop --engine, or use --engine=own)")
	}
	return "", fmt.Errorf("unknown engine %q (want %q)", s, EngineOwn)
}

// session and mount are what Session and Share need of an engine.
type session interface {
	encrypted() bool
	close() error
	mount(share string) (mount, error)
}

type mount interface {
	readDir(ctx context.Context, path string, max int) ([]Entry, error)
	statfs(ctx context.Context, path string) (FSInfo, error)
	stat(ctx context.Context, path string) (size int64, dir bool, err error)
	writeFile(ctx context.Context, path string, data []byte) error
	open(ctx context.Context, path string) (io.ReadCloser, error)
	remove(ctx context.Context, path string) error
	close() error
}

// credentialed is implemented by Authenticators whose credentials the
// in-house engine can use (NTLM today).
type credentialed interface{ credentials() Credentials }

func (n NTLM) credentials() Credentials { return n.Credentials }

// ---- in-house engine ----

type ownSession struct{ c *smb.ClientConn }

func dialOwn(ctx context.Context, t Target, o Options, conn net.Conn, c Credentials, init Initiator) (session, error) {
	so := smb.ClientOptions{User: c.User, Password: c.Password, Domain: c.Domain, Host: t.Host, AllowUnencrypted: o.AllowUnencrypted}
	if init != nil {
		so.GSS = init
	}
	cc, err := smb.ClientDial(ctx, conn, so)
	if err != nil {
		var se *smb.StatusError
		var ge *smb.GSSError
		if errors.As(err, &ge) || (errors.As(err, &se) && se.Command == "SESSION_SETUP") {
			return nil, &StepError{StepAuth, err}
		}
		return nil, &StepError{StepConnect, err}
	}
	return &ownSession{cc}, nil
}

func (s *ownSession) encrypted() bool { return s.c.Encrypted() }

func (s *ownSession) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.c.Logoff(ctx)
}

func (s *ownSession) mount(share string) (mount, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sh, err := s.c.Mount(ctx, share)
	if err != nil {
		return nil, err
	}
	return &ownMount{sh}, nil
}

type ownMount struct{ sh *smb.ClientShare }

func (m *ownMount) readDir(ctx context.Context, path string, max int) ([]Entry, error) {
	des, err := m.sh.ReadDir(ctx, path)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(des))
	for _, e := range des {
		if !validName(e.Name) {
			continue
		}
		if len(out) >= max {
			return out, fmt.Errorf("%s: %w (%d)", path, ErrTooMany, max)
		}
		out = append(out, Entry{Name: e.Name, Size: e.Size, Dir: e.IsDir(), Symlink: e.IsReparse(), ModTime: e.ModTime})
	}
	return out, nil
}

func (m *ownMount) statfs(ctx context.Context, path string) (FSInfo, error) {
	f, err := m.sh.StatfsAt(ctx, path)
	if err != nil {
		return FSInfo{}, err
	}
	return fsInfoOf(f.Unit, f.Total, f.Free, f.Avail)
}

func (m *ownMount) stat(ctx context.Context, path string) (int64, bool, error) {
	i, err := m.sh.Stat(ctx, path)
	return i.Size, i.IsDir(), err
}

func (m *ownMount) writeFile(ctx context.Context, path string, data []byte) error {
	return m.sh.WriteFile(ctx, path, data)
}

func (m *ownMount) open(ctx context.Context, path string) (io.ReadCloser, error) {
	f, err := m.sh.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (m *ownMount) remove(ctx context.Context, path string) error { return m.sh.Remove(ctx, path) }

func (m *ownMount) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return m.sh.Close(ctx)
}
