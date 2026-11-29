// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sync"
	"time"
)

// What a hostile server is not allowed to make the client do.
const (
	clDirBuf = 1 << 20
	// clMaxIdleBatches is how many QUERY_DIRECTORY answers in a row may add
	// nothing to a listing (a batch of "." and ".." only) before the server is
	// taken to be stalling the walk instead of ending it.
	clMaxIdleBatches = 16
)

// clMaxDirEntries is the number of entries one directory listing may return; a
// variable so a test can lower it.
var clMaxDirEntries = 1 << 22

var errClientEmptyBatch = errors.New("smb: the server answered QUERY_DIRECTORY with success and no entry")

func (s *ClientShare) rt(ctx context.Context, cmd command, charge uint16, b []byte, op string) (clResult, error) {
	r, err := s.c.roundTrip(ctx, cmd, s.tid, charge, b, nil, false)
	if err != nil {
		return r, err
	}
	if r.h.status != statusSuccess {
		r.release()
		return clResult{h: r.h}, &StatusError{op, r.h.status}
	}
	return r, nil
}

func (s *ClientShare) open(ctx context.Context, p string, access, attrs, disp, opts uint32) (clCreated, error) {
	name, err := clPath(p)
	if err != nil {
		return clCreated{}, err
	}
	r, err := s.rt(ctx, cmdCreate, 1, clCreateRequest(name, access, attrs, disp, opts), "CREATE")
	if err != nil {
		return clCreated{}, err
	}
	c, err := parseCreateResp(r.msg)
	r.release() // clCreated holds copies, nothing of the frame
	return c, err
}

func (s *ClientShare) closeID(ctx context.Context, id [16]byte) error {
	r, err := s.rt(ctx, cmdClose, 1, clCloseRequest(id), "CLOSE")
	r.release()
	return err
}

// ClientInfo is what Stat knows.
type ClientInfo struct {
	Name    string
	Size    int64
	Attrs   uint32
	ModTime time.Time
}

func (i ClientInfo) IsDir() bool { return i.Attrs&attrDirectory != 0 }

// Stat opens p for its attributes only (a reparse point is not followed) and
// closes it.
func (s *ClientShare) Stat(ctx context.Context, p string) (ClientInfo, error) {
	cr, err := s.open(ctx, p, accReadAttributes|accSynchronize, 0, uint32(dispOpen), optOpenReparse)
	if err != nil {
		return ClientInfo{}, err
	}
	if err := s.closeID(ctx, cr.id); err != nil {
		return ClientInfo{}, err
	}
	return ClientInfo{Name: p, Size: int64(min(cr.eof, 1<<62)), Attrs: cr.attrs, ModTime: fileTime(cr.mtime)}, nil
}

// ReadDir lists a directory: QUERY_DIRECTORY until STATUS_NO_MORE_FILES, "." and
// ".." left out.
func (s *ClientShare) ReadDir(ctx context.Context, p string) ([]ClientDirEntry, error) {
	cr, err := s.open(ctx, p, accListDirectory|accReadAttributes|accSynchronize, 0, uint32(dispOpen), optDirectory)
	if err != nil {
		return nil, err
	}
	defer s.closeID(context.WithoutCancel(ctx), cr.id)
	out := min(clDirBuf, s.c.maxTrans)
	var all []ClientDirEntry
	idle := 0
	for restart := true; ; restart = false {
		r, err := s.c.roundTrip(ctx, cmdQueryDirectory, s.tid, creditCharge(int(out)), clQueryDirRequest(cr.id, restart, out), nil, false)
		if err != nil {
			return nil, err
		}
		if r.h.status == statusNoMoreFiles {
			r.release()
			return all, nil
		}
		if r.h.status != statusSuccess {
			return nil, &StatusError{"QUERY_DIRECTORY", r.h.status}
		}
		b, err := parseInfoResp(r.msg)
		if err != nil {
			return nil, err
		}
		es, err := parseDirEntries(b)
		r.release() // the entries hold copies of the names
		if err != nil {
			return nil, err
		}
		before := len(all)
		for _, e := range es {
			if e.Name == "." || e.Name == ".." {
				continue
			}
			if len(all) >= clMaxDirEntries {
				return nil, errors.New("smb: the directory listing is longer than the client accepts")
			}
			all = append(all, e)
		}
		if len(all) > before {
			idle = 0
		} else if idle++; idle > clMaxIdleBatches {
			return nil, errClientEmptyBatch
		}
	}
}

// ClientFsInfo is the share's capacity.
type ClientFsInfo struct {
	Unit, Total, Free, Avail uint64 // bytes per allocation unit, then units
}

// Statfs reads FileFsFullSizeInformation through the share's root.
func (s *ClientShare) Statfs(ctx context.Context) (ClientFsInfo, error) {
	return s.StatfsAt(ctx, "")
}

// StatfsAt reads the volume size through the directory p; a path that does not
// exist is an error, as for Stat.
func (s *ClientShare) StatfsAt(ctx context.Context, p string) (ClientFsInfo, error) {
	cr, err := s.open(ctx, p, accReadAttributes|accSynchronize, 0, uint32(dispOpen), optDirectory)
	if err != nil {
		return ClientFsInfo{}, err
	}
	defer s.closeID(context.WithoutCancel(ctx), cr.id)
	r, err := s.rt(ctx, cmdQueryInfo, 1, clQueryInfoRequest(infoTypeFilesystem, fsFullSizeInfo, 4096, cr.id), "QUERY_INFO")
	if err != nil {
		return ClientFsInfo{}, err
	}
	b, err := parseInfoResp(r.msg)
	if err != nil {
		return ClientFsInfo{}, err
	}
	f, err := parseFullSize(b)
	if err != nil {
		return ClientFsInfo{}, err
	}
	return ClientFsInfo{f.unit, f.total, f.free, f.avail}, nil
}

// ClientFile is an open file, read-only.
type ClientFile struct {
	s    *ClientShare
	id   [16]byte
	size int64
	off  int64
	ctx  context.Context

	// Read's read-ahead: what a small Read fetched beyond what it was asked
	// for, kept in the frame it arrived in (raBuf) until it is consumed.
	ra    []byte
	raBuf []byte
	end   bool  // the file's size was reached: the next Read is io.EOF, no round trip
	rerr  error // an error that came with data, owed after the data
}

// Open opens p for reading. ctx bounds every read made through the file.
func (s *ClientShare) Open(ctx context.Context, p string) (*ClientFile, error) {
	cr, err := s.open(ctx, p, accReadData|accReadAttributes|accSynchronize, 0, uint32(dispOpen), optNonDirectory)
	if err != nil {
		return nil, err
	}
	return &ClientFile{s: s, id: cr.id, size: int64(min(cr.eof, 1<<62)), ctx: ctx}, nil
}

// Size is the length the server reported at open.
func (f *ClientFile) Size() int64 { return f.size }

// A large read is cut into pieces of clReadChunk, clReadWindow of them in flight
// at once: the credits the server granted pay for them, and one round trip no
// longer stands between two pieces.
const (
	clReadChunk  = 2 << 20
	clReadWindow = 4
)

// chunk is the size of one pipelined piece: never more than the server's
// MaxReadSize.
func (f *ClientFile) chunk() int {
	if m := int(f.s.c.maxRead); m > 0 {
		return min(clReadChunk, m)
	}
	return clReadChunk
}

// fetch reads want bytes at off, and fewer only at the end of the file. A READ
// may never return more than was asked (parseReadResp refuses it): that is a
// server writing past our buffer.
//
// The data lies in a buffer of the freelists: buf is what the caller hands to
// putBuf once it is done with data (nil when there is nothing to hand back).
func (f *ClientFile) fetch(ctx context.Context, off int64, want int) (data, buf []byte, err error) {
	var out []byte
	for len(out) < want {
		n := uint32(min(want-len(out), int(f.s.c.maxRead)))
		r, err := f.s.rt(ctx, cmdRead, creditCharge(int(n)), clReadRequest(f.id, uint64(off)+uint64(len(out)), n), "READ")
		if err != nil {
			var se *StatusError
			if errors.As(err, &se) && se.Status == statusEndOfFile {
				return out, out, nil
			}
			return out, out, err
		}
		data, err := parseReadResp(r.msg, n)
		if err != nil {
			r.release()
			return out, out, err
		}
		if len(data) == 0 {
			r.release()
			return out, out, nil
		}
		if out == nil && len(data) == want {
			return data, r.buf, nil // the whole answer, handed on as it came
		}
		out = accumulate(out, data, want)
		r.release()
	}
	return out, out, nil
}

// accumulate adds one reply to what a fetch has so far, in a buffer sized for
// all of it the first time.
func accumulate(out, data []byte, want int) []byte {
	if out == nil {
		out = getBuf(want)
	}
	return append(out, data...)
}

// ReadAt fills p from offset off, with the pieces of a large p read
// concurrently. It returns io.EOF when the file ends before p is full.
func (f *ClientFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	size := f.chunk()
	pieces := (len(p) + size - 1) / size
	if pieces == 1 {
		// one READ: no goroutine, no slices, no channel
		data, buf, err := f.fetch(f.ctx, off, len(p))
		n := copy(p, data)
		putBuf(buf)
		if err != nil {
			return n, err
		}
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	got := make([]int, pieces)
	errs := make([]error, pieces)
	slot := make(chan struct{}, clReadWindow)
	var wg sync.WaitGroup
	for i := range pieces {
		lo, hi := i*size, min((i+1)*size, len(p))
		slot <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slot; wg.Done() }()
			data, buf, err := f.fetch(f.ctx, off+int64(lo), hi-lo)
			got[i], errs[i] = copy(p[lo:hi], data), err
			putBuf(buf)
		}()
	}
	wg.Wait()
	n := 0
	for i := range pieces {
		n += got[i]
		if errs[i] != nil {
			return n, errs[i]
		}
		if got[i] < min(size, len(p)-i*size) {
			return n, io.EOF
		}
	}
	return n, nil
}

// WriteTo copies the rest of the file to w with clReadWindow READs in flight,
// which is what io.Copy uses instead of a round trip per buffer. Each piece is
// written from the response it arrived in.
func (f *ClientFile) WriteTo(w io.Writer) (int64, error) {
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	size := f.chunk()
	var total int64
	if len(f.ra) > 0 { // what a small Read fetched ahead goes out first
		n, err := w.Write(f.ra)
		total += int64(n)
		f.off += int64(n)
		f.ra = f.ra[n:]
		if len(f.ra) == 0 {
			f.dropAhead()
		}
		if err != nil {
			return total, err
		}
		if len(f.ra) > 0 {
			return total, io.ErrShortWrite
		}
	}
	if f.end {
		return total, f.rerr
	}
	type piece struct {
		data, buf []byte
		err       error
	}
	var queue []chan piece
	next := f.off
	issue := func() {
		ch, at := make(chan piece, 1), next
		next += int64(size)
		queue = append(queue, ch)
		go func() {
			data, buf, err := f.fetch(ctx, at, size)
			ch <- piece{data, buf, err}
		}()
	}
	for range clReadWindow {
		issue()
	}
	for len(queue) > 0 {
		r := <-queue[0]
		queue = queue[1:]
		if len(r.data) > 0 {
			n, err := w.Write(r.data)
			putBuf(r.buf) // a Writer must not keep p, so the frame can be reused
			total += int64(n)
			f.off += int64(n)
			if err != nil {
				return total, err
			}
			if n < len(r.data) {
				return total, io.ErrShortWrite
			}
		}
		if r.err != nil {
			return total, r.err
		}
		if len(r.data) < size {
			return total, nil
		}
		issue()
	}
	return total, nil
}

// clReadAhead is the most a small Read fetches in one READ: a Read of less
// asks the server for the rest of the file, up to this, once, instead of one
// round trip per call (io.ReadAll starts at 512 bytes).
const clReadAhead = 256 << 10

func (f *ClientFile) dropAhead() {
	putBuf(f.raBuf)
	f.ra, f.raBuf = nil, nil
}

func (f *ClientFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(f.ra) == 0 && len(p) < clReadAhead && f.s.c.maxRead > 0 && !f.end {
		rem := f.size - f.off
		want := clReadAhead
		if rem > 0 {
			want = int(min(rem, int64(want)))
		}
		data, buf, err := f.fetch(f.ctx, f.off, min(want, int(f.s.c.maxRead)))
		if len(data) == 0 {
			putBuf(buf)
			if err == nil {
				err = io.EOF
			}
			return 0, err
		}
		f.ra, f.raBuf, f.rerr = data, buf, err
		// the size the server reported at open is reached: the end, with no
		// further READ to be told so
		f.end = f.size > 0 && f.off+int64(len(data)) >= f.size || err != nil
	}
	if len(f.ra) > 0 {
		n := copy(p, f.ra)
		f.ra = f.ra[n:]
		f.off += int64(n)
		if len(f.ra) == 0 {
			f.dropAhead()
		}
		return n, nil
	}
	if f.end {
		if f.rerr != nil {
			return 0, f.rerr
		}
		return 0, io.EOF
	}
	n, err := f.ReadAt(p, f.off)
	f.off += int64(n)
	if n > 0 && err == io.EOF {
		err = nil
	}
	return n, err
}

// Close releases the handle.
func (f *ClientFile) Close() error {
	f.dropAhead()
	return f.s.closeID(context.WithoutCancel(f.ctx), f.id)
}

// WriteFile creates or truncates p and writes data to it.
func (s *ClientShare) WriteFile(ctx context.Context, p string, data []byte) error {
	cr, err := s.open(ctx, p, accWriteData|accReadAttributes|accSynchronize, 0x80, uint32(dispOverwriteIf), optNonDirectory)
	if err != nil {
		return err
	}
	defer s.closeID(context.WithoutCancel(ctx), cr.id)
	size := int(min(int64(s.c.maxWrite), clWriteChunk))
	if size <= 0 && len(data) > 0 {
		return errors.New("smb: the server accepts no WRITE")
	}
	if len(data) <= size {
		return s.writeRange(ctx, cr.id, 0, data)
	}
	// pieces of clWriteChunk, clWriteWindow of them in flight: the server
	// decrypts and stores one while the next is encrypted here
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	slot := make(chan struct{}, clWriteWindow)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	size = max(size, 1) // never a loop that does not advance
	for off := 0; off < len(data); off += size {
		slot <- struct{}{}
		mu.Lock()
		failed := first != nil
		mu.Unlock()
		if failed {
			<-slot
			break
		}
		piece := data[off:min(off+size, len(data))]
		wg.Add(1)
		go func() {
			defer func() { <-slot; wg.Done() }()
			if err := s.writeRange(ctx, cr.id, off, piece); err != nil {
				mu.Lock()
				if first == nil {
					first = err
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return first
}

// A bulk write is cut into pieces of clWriteChunk, clWriteWindow in flight. The
// piece leaves room in a frame of 1 MiB for the headers, so its request and its
// sealed copy each come from (and go back to) one freelist.
const (
	clWriteChunk  = clBufMax - 4096
	clWriteWindow = 4
)

// writeRange writes data at off, one WRITE after the other until the server has
// taken all of it (a server may write less than it was sent).
func (s *ClientShare) writeRange(ctx context.Context, id [16]byte, off int, data []byte) error {
	for done := 0; done < len(data); {
		n := min(len(data)-done, int(s.c.maxWrite))
		req := clWriteFrame(id, uint64(off+done), data[done:done+n])
		r, err := s.c.roundTripFrame(ctx, cmdWrite, s.tid, creditCharge(n), req, nil, false)
		putBuf(req)
		if err == nil && r.h.status != statusSuccess {
			r.release()
			err = &StatusError{"WRITE", r.h.status}
		}
		if err != nil {
			return err
		}
		w, err := parseWriteResp(r.msg)
		r.release()
		if err != nil {
			return err
		}
		if w == 0 || int(w) > n {
			return errors.New("smb: the server wrote an impossible number of bytes")
		}
		done += int(w)
	}
	return nil
}

// Remove deletes a file or an empty directory: it opens with DELETE and
// delete-on-close, and the close does the deletion.
func (s *ClientShare) Remove(ctx context.Context, p string) error {
	cr, err := s.open(ctx, p, accDelete|accReadAttributes|accSynchronize, 0, uint32(dispOpen), uint32(optDeleteOnClose)|optOpenReparse)
	if err != nil {
		return err
	}
	return s.closeID(ctx, cr.id)
}
