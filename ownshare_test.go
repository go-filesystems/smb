package smb_test

import (
	"context"
	"os"
	"time"

	fssmb "github.com/go-filesystems/smb"
)

// ownShare is a share mounted by the in-house client, with the context its
// calls run under, so the tests read like plain file calls. Until v0.22.0 the
// same tests were written against a foreign client (go-smb2) whose share had
// this shape; the adapter keeps their bodies readable and their assertions
// unchanged.
type ownShare struct {
	*fssmb.ClientShare
	ctx context.Context
}

// mountShare mounts name on s; the share is closed with Umount.
func mountShare(s *fssmb.ClientConn, name string) (*ownShare, error) {
	ctx := context.Background()
	cs, err := s.Mount(ctx, name)
	if err != nil {
		return nil, err
	}
	return &ownShare{cs, ctx}, nil
}

// ownInfo is what Stat and ReadDir return, with the accessors a file listing has.
type ownInfo struct {
	name string
	size int64
	dir  bool
	mt   time.Time
}

func (i ownInfo) Name() string       { return i.name }
func (i ownInfo) Size() int64        { return i.size }
func (i ownInfo) IsDir() bool        { return i.dir }
func (i ownInfo) ModTime() time.Time { return i.mt }

func (o *ownShare) Umount() error { return o.ClientShare.Close(o.ctx) }

func (o *ownShare) ReadFile(p string) ([]byte, error) { return readAll(o.ctx, o.ClientShare, p) }

func (o *ownShare) WriteFile(p string, b []byte, _ os.FileMode) error {
	return o.ClientShare.WriteFile(o.ctx, p, b)
}

func (o *ownShare) Remove(p string) error { return o.ClientShare.Remove(o.ctx, p) }

func (o *ownShare) Open(p string) (*fssmb.ClientFile, error) { return o.ClientShare.Open(o.ctx, p) }

func (o *ownShare) Stat(p string) (ownInfo, error) {
	i, err := o.ClientShare.Stat(o.ctx, p)
	if err != nil {
		return ownInfo{}, err
	}
	return ownInfo{p, i.Size, i.IsDir(), i.ModTime}, nil
}

func (o *ownShare) ReadDir(p string) ([]ownInfo, error) {
	if p == "." {
		p = ""
	}
	es, err := o.ClientShare.ReadDir(o.ctx, p)
	if err != nil {
		return nil, err
	}
	out := make([]ownInfo, len(es))
	for i, e := range es {
		out[i] = ownInfo{e.Name, e.Size, e.IsDir(), e.ModTime}
	}
	return out, nil
}

func (o *ownShare) Mkdir(p string, _ os.FileMode) error { return o.ClientShare.TestMkdir(o.ctx, p) }

func (o *ownShare) Chtimes(p string, atime, mtime time.Time) error {
	return o.ClientShare.TestChtimes(o.ctx, p, atime, mtime)
}
