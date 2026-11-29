package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	smb2 "github.com/go-filesystems/go-smb2"
	smb "github.com/go-filesystems/smb"
)

// Engine names the protocol engine a Session runs on.
type Engine string

const (
	// EngineOwn is this module's in-house SMB 3.1.1 engine (cl_*.go). It is
	// the default.
	EngineOwn Engine = "own"
	// EngineGoSMB2 is the go-smb2 fork. Deprecated: kept selectable for one
	// release (v0.21.x) and removed in the next minor release.
	EngineGoSMB2 Engine = "go-smb2"
)

// DeprecationNotice is printed when EngineGoSMB2 is selected.
const DeprecationNotice = "smb: the go-smb2 engine is deprecated and will be removed in the next minor release (v0.22.0); the in-house engine is the default"

// ParseEngine reads an engine name; the empty string is the default.
func ParseEngine(s string) (Engine, error) {
	switch Engine(s) {
	case "", EngineOwn:
		return EngineOwn, nil
	case EngineGoSMB2:
		return EngineGoSMB2, nil
	}
	return "", fmt.Errorf("unknown engine %q (want %q or %q)", s, EngineOwn, EngineGoSMB2)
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

func (o Options) notice(msg string) {
	if o.Notify != nil {
		o.Notify(msg)
		return
	}
	fmt.Fprintln(os.Stderr, msg)
}

// ---- in-house engine ----

type ownSession struct{ c *smb.ClientConn }

func dialOwn(ctx context.Context, t Target, o Options, conn net.Conn, c Credentials, init Initiator) (session, error) {
	so := smb.ClientOptions{User: c.User, Password: c.Password, Domain: c.Domain, Host: t.Host, AllowUnencrypted: o.AllowUnencrypted}
	if init != nil {
		so.GSS = init // smb2.Initiator has the method set of smb.GSSInitiator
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

// ---- go-smb2 engine (deprecated) ----

type gs2Session struct{ s *smb2.Session }

func dialGS2(ctx context.Context, t Target, o Options, conn net.Conn, init Initiator) (session, error) {
	d := &smb2.Dialer{
		Negotiator: smb2.Negotiator{RequireMessageSigning: true, RequireEncryption: !o.AllowUnencrypted},
		Initiator:  init,
	}
	s, err := d.DialConn(ctx, conn, t.Addr())
	if err != nil {
		conn.Close()
		var re *smb2.ResponseError
		if errors.As(err, &re) {
			return nil, &StepError{StepAuth, err}
		}
		return nil, &StepError{StepConnect, err}
	}
	return &gs2Session{s}, nil
}

func (s *gs2Session) encrypted() bool { return s.s.Encrypted() }
func (s *gs2Session) close() error    { return s.s.Logoff() }

func (s *gs2Session) mount(share string) (mount, error) {
	sh, err := s.s.Mount(share)
	if err != nil {
		return nil, err
	}
	return &gs2Mount{sh}, nil
}

type gs2Mount struct{ sh *smb2.Share }

func (m *gs2Mount) readDir(ctx context.Context, path string, max int) ([]Entry, error) {
	f, err := m.sh.WithContext(ctx).Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readEntries(f, path, max)
}

func (m *gs2Mount) statfs(ctx context.Context, path string) (FSInfo, error) {
	fi, err := m.sh.WithContext(ctx).Statfs(path)
	if err != nil {
		return FSInfo{}, err
	}
	return fsInfoOf(fi.BlockSize(), fi.TotalBlockCount(), fi.FreeBlockCount(), fi.AvailableBlockCount())
}

func (m *gs2Mount) stat(ctx context.Context, path string) (int64, bool, error) {
	st, err := m.sh.WithContext(ctx).Stat(path)
	if err != nil {
		return 0, false, err
	}
	return st.Size(), st.IsDir(), nil
}

func (m *gs2Mount) writeFile(ctx context.Context, path string, data []byte) error {
	return m.sh.WithContext(ctx).WriteFile(path, data, 0o600)
}

func (m *gs2Mount) open(ctx context.Context, path string) (io.ReadCloser, error) {
	f, err := m.sh.WithContext(ctx).Open(path)
	if err != nil {
		return nil, err // not f: a nil *smb2.File in the interface is not nil
	}
	return f, nil
}

func (m *gs2Mount) remove(ctx context.Context, path string) error {
	return m.sh.WithContext(ctx).Remove(path)
}

func (m *gs2Mount) close() error { return m.sh.Umount() }
