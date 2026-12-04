// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

// Create dispositions: what to do about a file that is or is not there.
const (
	dispSupersede   uint32 = 0
	dispOpen        uint32 = 1
	dispCreate      uint32 = 2
	dispOpenIf      uint32 = 3
	dispOverwrite   uint32 = 4
	dispOverwriteIf uint32 = 5
)

// Create options this server reads.
const (
	optDirectoryFile    uint32 = 0x00000001
	optNonDirectoryFile uint32 = 0x00000040
	optDeleteOnClose    uint32 = 0x00001000
)

// Create actions, reported back so a client knows what happened.
const (
	actionSuperseded  uint32 = 0
	actionOpened      uint32 = 1
	actionCreated     uint32 = 2
	actionOverwritten uint32 = 3
)

// volumeSyncer is a Filesystem that can be asked to put everything it has
// accepted on its backing store: (*hfsplus.Volume).Sync is one. A FLUSH on a
// handle with no WritableFile of its own is passed to it.
type volumeSyncer interface{ Sync() error }

// An openFile is one handle a client holds.
type openFile struct {
	id            [16]byte
	path          string // as the driver spells it: "/sub/file.txt"
	share         *share
	dir           bool
	deleteOnClose bool

	// access is the DesiredAccess the CREATE asked for, generic bits expanded
	// (see grantedAccess); a server-side copy checks it (copychunk.go).
	access uint32

	// ro is read-only for THIS handle: the share's own answer plus the one
	// for the user who connected the tree (see access.go). Every refusal and
	// every read-only bit in a reply reads this rather than share.ro, so two
	// people holding the same share get their own answer.
	ro bool

	// pipe is set when this handle is not a file at all: see pipe.go. Every
	// command that would touch a filesystem checks it FIRST, because IPC$ has
	// no filesystem and share.fsys is nil there.
	pipe *pipe

	// f is the driver's positional handle when it has one. A driver without
	// Opener leaves this nil and the whole-file path is used instead, which is
	// O(size) per request and is why the probe exists.
	f filesystem.File
	w filesystem.WritableFile

	// session is the session that opened it, and resumeKey the key a
	// server-side copy names it by once asked for (copychunk.go).
	// pinAccess and pinWrite are the times this handle froze with -1 or a value
	// (MS-FSCC 2.4.7), put back after writes and the close; -2 clears them.
	pinAccess, pinWrite pinned

	// session and tree are the Open's own SessionId and TreeConnect
	// ([MS-SMB2] 3.3.5.9: Open.Session, Open.TreeConnect); fileByID refuses a
	// request from any other.
	session      uint64
	tree         uint32
	resumeKey    [24]byte
	hasResumeKey bool
}

// allOnesFileID is how a chained request says "the file the previous operation
// opened". macOS sends CREATE and QUERY_INFO together and puts this in the
// second one, so a server that looks it up literally finds nothing.
var allOnesFileID = [16]byte{
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
}

// fileByID resolves the FileId a request names to the Open it belongs to, for
// THAT request only. [MS-SMB2] 3.3.5.10 (READ), 3.3.5.12 (WRITE) and 3.3.5.13
// (CLOSE), and the same lookup in every other command that takes a FileId, look
// the Open up in Session.OpenTable and fail with STATUS_FILE_CLOSED when it is
// not there; an Open lives in the session and tree that created it, so another
// session (or another tree of the same session) naming its id finds nothing.
// The caller turns nil into STATUS_FILE_CLOSED.
//
// The all-ones FileId is [MS-SMB2] 3.3.5.2.7.2: in a RELATED operation of a
// compound it stands for the FileId the previous operation of the SAME chain
// produced. chain() substitutes it, from a value local to that chain, before the
// request reaches a handler (see relatedFileIDOffset); an all-ones id that is
// still there names nothing. There is no connection-wide "last file", which
// would let one session (or one chain running beside another) reach a handle
// another created. The Open that is found is held to the session and tree check.
func (c *conn) fileByID(h header, b []byte) *openFile {
	if len(b) < 16 {
		return nil
	}
	id := [16]byte(b[:16])
	if id == allOnesFileID {
		return nil
	}
	of := c.files[id]
	if of == nil || of.session != h.sessionID || of.tree != h.treeID {
		return nil
	}
	return of
}

// create opens or makes a file, and is where most of a mount's decisions are.
func (c *conn) create(h header, body []byte, msg []byte) ([]byte, error) {
	tc := c.tree(h)
	if tc == nil {
		return errorResponse(h, statusNetworkNameDeleted), nil
	}
	sh := tc.sh
	// CREATE stats, may write, stats again and opens. Two clients creating the
	// same file would otherwise both find it missing.
	defer sh.changing()()
	if len(body) < 56 {
		return nil, fmt.Errorf("smb: CREATE body of %d bytes is too short", len(body))
	}
	disposition := binary.LittleEndian.Uint32(body[36:])
	options := binary.LittleEndian.Uint32(body[40:])
	nameOff := int(binary.LittleEndian.Uint16(body[44:]))
	nameLen := int(binary.LittleEndian.Uint16(body[46:]))
	if nameOff < 0 || nameLen < 0 || nameOff+nameLen > len(msg) {
		return nil, fmt.Errorf("smb: the file name is not inside the message")
	}
	name := fromUTF16le(msg[nameOff : nameOff+nameLen])
	if sh.ipc {
		// Not a path: a pipe name. IPC$ has no filesystem behind it, and the
		// handle that comes back speaks DCE/RPC.
		return c.openPipe(h, name)
	}
	p, ok := smbPathToFS(name)
	if !ok {
		return errorResponse(h, statusObjectNameNotFound), nil
	}

	writing := disposition != dispOpen
	if writing && tc.ro {
		return errorResponse(h, statusMediaWriteProtected), nil
	}

	// SMB is caseless and this server says so; the driver underneath may not
	// be. See casefold.go: the name is taken as it came unless nothing is
	// there under it.
	p = resolveCase(sh.fsys, p)

	st, statErr := sh.fsys.Stat(p)
	exists := statErr == nil
	action := actionOpened

	switch {
	case exists && (disposition == dispCreate):
		return errorResponse(h, statusObjectNameCollision), nil
	case !exists && (disposition == dispOpen || disposition == dispOverwrite):
		return errorResponse(h, statusObjectNameNotFound), nil
	case !exists && (disposition == dispCreate || disposition == dispOpenIf ||
		disposition == dispOverwriteIf || disposition == dispSupersede):
		if options&optDirectoryFile != 0 {
			if err := sh.fsys.MkDir(p, 0o755); err != nil {
				return errorResponse(h, statusFor(err, statusAccessDenied)), nil
			}
		} else if err := sh.fsys.WriteFile(p, nil, 0o644); err != nil {
			return errorResponse(h, statusFor(err, statusAccessDenied)), nil
		}
		action = actionCreated
		if st, statErr = sh.fsys.Stat(p); statErr != nil {
			return errorResponse(h, statusFor(statErr, statusObjectNameNotFound)), nil
		}
	case exists && (disposition == dispOverwrite || disposition == dispOverwriteIf || disposition == dispSupersede):
		if isDir(st) {
			return errorResponse(h, statusFileIsADirectory), nil
		}
		if err := sh.fsys.WriteFile(p, nil, 0o644); err != nil {
			return errorResponse(h, statusFor(err, statusAccessDenied)), nil
		}
		action = actionOverwritten
		if disposition == dispSupersede {
			action = actionSuperseded
		}
		if st, statErr = sh.fsys.Stat(p); statErr != nil {
			return errorResponse(h, statusFor(statErr, statusObjectNameNotFound)), nil
		}
	}

	// A client says what it expects to find, and being told the truth is what
	// lets it fall back instead of failing later on a read.
	dir := isDir(st)
	if dir && options&optNonDirectoryFile != 0 {
		return errorResponse(h, statusFileIsADirectory), nil
	}
	if !dir && options&optDirectoryFile != 0 {
		return errorResponse(h, statusNotADirectory), nil
	}

	// FILE_DELETE_ON_CLOSE is a delete: on a connection that may not write it
	// is refused here, not accepted and then silently not carried out.
	if tc.ro && options&optDeleteOnClose != 0 {
		return errorResponse(h, statusAccessDenied), nil
	}
	of := &openFile{path: p, share: sh, access: grantedAccess(binary.LittleEndian.Uint32(body[24:])), ro: tc.ro, dir: dir, deleteOnClose: options&optDeleteOnClose != 0, session: h.sessionID, tree: h.treeID}
	if !dir {
		if o, canOpen := sh.fsys.(filesystem.Opener); canOpen {
			if f, err := o.OpenFile(p); err == nil {
				of.f = f
				// The positional write path is an upgrade OF the open file,
				// probed on the File and not on the Filesystem: a driver can
				// return a plain File for one file and a writable one for the
				// next.
				if w, canWrite := f.(filesystem.WritableFile); canWrite {
					of.w = w
				}
			}
		}
	}
	if action == actionCreated {
		sh.notify(p, actionAdded)
	}
	c.nextFile++
	binary.LittleEndian.PutUint64(of.id[:8], c.nextFile)
	binary.LittleEndian.PutUint64(of.id[8:], uint64(h.treeID))
	c.files[of.id] = of
	c.nOpen.Add(1)

	const bodyLen = 88
	b := append(responseTo(h, statusSuccess), make([]byte, bodyLen+1)...)
	rb := b[headerLen:]
	binary.LittleEndian.PutUint16(rb[0:], 89)
	binary.LittleEndian.PutUint32(rb[4:], action)
	writeTimes(rb[8:], timesOf(sh.fsys, p))
	size := sizeOf(st)
	binary.LittleEndian.PutUint64(rb[40:], allocationOf(size))
	binary.LittleEndian.PutUint64(rb[48:], size)
	binary.LittleEndian.PutUint32(rb[56:], attributesOf(st, tc.ro))
	copy(rb[64:], of.id[:])
	// The contexts offset stays ZERO because there are none. Pointing it at
	// the one pad byte the structure size accounts for is what a real client
	// rejects: it requires the offset to be eight-byte aligned, and 153 is
	// not. Zero is how "there are none" is spelled.
	return b, nil
}

// timesOf asks the filesystem for the times it records for p, when it can
// (filesystem.TimesReader). It returns nil when the driver has no such
// capability or the call fails, and the caller then writes the old fallback.
func timesOf(fsys filesystem.Filesystem, p string) *filesystem.FileTimes {
	tr, ok := fsys.(filesystem.TimesReader)
	if !ok {
		return nil
	}
	ft, err := tr.Times(p)
	if err != nil {
		return nil
	}
	return &ft
}

// filetimeOf is a Timestamp as FILETIME. A time that is not recorded, or lies
// before 1601 and so has no FILETIME, is 0.
//
// Zero is what [MS-FSCC] 2.4.7 FILE_BASIC_INFORMATION leaves it: "a valid time
// for this field is an integer greater than or equal to 0", and 0 is the value
// that says "not specified" (it means "do not change" when a client sets). A
// server with no value reports none rather than inventing one.
func filetimeOf(ts filesystem.Timestamp) uint64 {
	t, ok := ts.Get()
	if !ok || t.Year() < 1601 {
		return 0
	}
	return filetime(t)
}

// writeTimes fills the four timestamps a client shows: CreationTime,
// LastAccessTime, LastWriteTime and ChangeTime, in that order (FILE_BASIC_INFORMATION).
//
// ft is what the filesystem records. Creation is its birth time, and each time
// the format does not keep is 0, "not specified". With ft nil -- a driver that
// does not report times -- all four are NOW, as they always were: a zero
// FILETIME is the year 1601, which a file manager displays as a date and a
// backup tool treats as ancient.
func writeTimes(b []byte, ft *filesystem.FileTimes) {
	if ft == nil {
		t := filetime(time.Now())
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint64(b[i*8:], t)
		}
		return
	}
	binary.LittleEndian.PutUint64(b[0:], filetimeOf(ft.Btime))
	binary.LittleEndian.PutUint64(b[8:], filetimeOf(ft.Atime))
	binary.LittleEndian.PutUint64(b[16:], filetimeOf(ft.Mtime))
	binary.LittleEndian.PutUint64(b[24:], filetimeOf(ft.Ctime))
}

func (c *conn) closeFile(h header, body []byte) ([]byte, error) {
	if len(body) < 24 {
		return nil, fmt.Errorf("smb: CLOSE body of %d bytes is too short", len(body))
	}
	of := c.fileByID(h, body[8:])
	if of == nil {
		return errorResponse(h, statusFileClosed), nil
	}
	c.closeOpen(of)

	b := append(responseTo(h, statusSuccess), make([]byte, 60)...)
	rb := b[headerLen:]
	binary.LittleEndian.PutUint16(rb[0:], 60)
	// Flags bit 0 means "the attributes below are filled in"; leaving it clear
	// says they are not, which is honest for a handle that has just gone.
	return b, nil
}

// closeOpen is everything that closing a handle does: CLOSE, and a LOGOFF that
// takes the session's handles with it.
func (c *conn) closeOpen(of *openFile) {
	if of.f != nil {
		of.f.Close()
	}
	if _, held := c.files[of.id]; held {
		c.nOpen.Add(-1)
	}
	delete(c.files, of.id)
	of.share.locks.releaseAll(of.id)
	c.cancelForFile(of.id)
	defer of.share.changing()() // the file may go with the handle
	// The listing this handle was paging through goes with it. It holds a Stat
	// for every entry in the directory, and a client that opens and closes
	// directories all day -- which is what a file manager does -- would
	// otherwise leave one behind each time.
	delete(c.searches, of.id)
	if !of.deleteOnClose {
		c.restorePinned(of) // a time the client froze survives the close
	}
	if of.deleteOnClose && !of.ro {
		if of.dir {
			of.share.fsys.DeleteDir(of.path)
		} else {
			of.share.fsys.DeleteFile(of.path)
		}
		of.share.notify(of.path, actionRemoved)
	}
}

func (c *conn) read(h header, body []byte) ([]byte, error) {
	if len(body) < 48 {
		return nil, fmt.Errorf("smb: READ body of %d bytes is too short", len(body))
	}
	length := int(binary.LittleEndian.Uint32(body[4:]))
	offset := int64(binary.LittleEndian.Uint64(body[8:]))
	of := c.fileByID(h, body[16:])
	if of == nil {
		return errorResponse(h, statusFileClosed), nil
	}
	if of.pipe != nil {
		return c.readPipe(h, of, length), nil
	}
	if of.dir {
		return errorResponse(h, statusInvalidDeviceRequest), nil
	}
	defer of.share.reading()()
	if length > maxReadSize {
		length = maxReadSize
	}
	if offset < 0 {
		return errorResponse(h, statusInvalidParameter), nil
	}
	// A lock nobody enforces is decoration. A read may cross a SHARED lock
	// held by somebody else; an exclusive one stops it.
	if of.share.locks.held(of.path, uint64(offset), uint64(length), of.id, false) {
		return errorResponse(h, statusFileLockConflict), nil
	}

	buf := make([]byte, length)
	var n int
	if of.f != nil {
		var err error
		n, err = of.f.ReadAt(buf, offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return errorResponse(h, statusFor(err, statusEndOfFile)), nil
		}
	} else {
		// No positional read: the whole file, every time. See Opener's
		// documentation for why a driver that cannot answer a byte range
		// should not pretend to.
		data, err := of.share.fsys.ReadFile(of.path)
		if err != nil {
			return errorResponse(h, statusFor(err, statusEndOfFile)), nil
		}
		if offset < int64(len(data)) {
			n = copy(buf, data[offset:])
		}
	}
	if n == 0 {
		// END_OF_FILE, not a zero-length success: a client that gets zero
		// bytes with success reads forever.
		return errorResponse(h, statusEndOfFile), nil
	}

	const bodyLen = 16
	b := append(responseTo(h, statusSuccess), make([]byte, bodyLen+n)...)
	rb := b[headerLen:]
	binary.LittleEndian.PutUint16(rb[0:], 17)
	rb[2] = headerLen + bodyLen // data offset, from the start of the message
	binary.LittleEndian.PutUint32(rb[4:], uint32(n))
	copy(rb[bodyLen:], buf[:n])
	return b, nil
}

func (c *conn) write(h header, body []byte, msg []byte) ([]byte, error) {
	if len(body) < 48 {
		return nil, fmt.Errorf("smb: WRITE body of %d bytes is too short", len(body))
	}
	dataOff := int(binary.LittleEndian.Uint16(body[2:]))
	length := int(binary.LittleEndian.Uint32(body[4:]))
	offset := int64(binary.LittleEndian.Uint64(body[8:]))
	of := c.fileByID(h, body[16:])
	if of == nil {
		return errorResponse(h, statusFileClosed), nil
	}
	if dataOff < 0 || length < 0 || length > len(msg) || dataOff > len(msg)-length {
		return nil, fmt.Errorf("smb: the write payload is not inside the message")
	}
	// MS-SMB2 §3.3.5.13: an Offset past what a signed 64-bit file position
	// holds is STATUS_INVALID_PARAMETER. Unchecked, it went negative here and
	// the fallback's splice indexed with it.
	if offset < 0 || offset > math.MaxInt64-int64(length) {
		return errorResponse(h, statusInvalidParameter), nil
	}
	data := msg[dataOff : dataOff+length]
	// A pipe is written even on IPC$, which is read-only as a share: what the
	// read-only flag is about is the filesystem, and there is none here.
	if of.pipe != nil {
		return c.writePipe(h, of, data), nil
	}
	if of.ro {
		return errorResponse(h, statusMediaWriteProtected), nil
	}
	if of.dir {
		return errorResponse(h, statusInvalidDeviceRequest), nil
	}
	// A write crosses NO lock held by anybody else, shared or exclusive.
	if of.share.locks.held(of.path, uint64(offset), uint64(length), of.id, true) {
		return errorResponse(h, statusFileLockConflict), nil
	}
	defer of.share.changing()()

	if of.w != nil {
		if _, err := of.w.WriteAt(data, offset); err != nil {
			return errorResponse(h, statusFor(err, statusAccessDenied)), nil
		}
		if err := of.w.Sync(); err != nil {
			return errorResponse(h, statusFor(err, statusAccessDenied)), nil
		}
	} else {
		// Read, splice, write the whole file back. O(size) per request, which
		// a client streaming in blocks turns into O(n^2) -- the reason
		// WritableFile exists. A failure here is reported and NEVER retried
		// through another path: it has already changed the file.
		old, err := of.share.fsys.ReadFile(of.path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errorResponse(h, statusFor(err, statusAccessDenied)), nil
		}
		end := offset + int64(len(data))
		if err := fallbackGrowth(int64(len(old)), end); err != nil {
			return errorResponse(h, statusFor(err, statusDiskFull)), nil
		}
		if int64(len(old)) < end {
			grown := make([]byte, end)
			copy(grown, old)
			old = grown
		}
		copy(old[offset:], data)
		if err := of.share.fsys.WriteFile(of.path, old, 0o644); err != nil {
			return errorResponse(h, statusFor(err, statusAccessDenied)), nil
		}
	}

	c.restorePinned(of)
	of.share.notify(of.path, actionModified)

	b := append(responseTo(h, statusSuccess), make([]byte, 16)...)
	rb := b[headerLen:]
	binary.LittleEndian.PutUint16(rb[0:], 17)
	binary.LittleEndian.PutUint32(rb[4:], uint32(length))
	return b, nil
}

// flush has nothing to do for a driver that has already written, and says so
// with success rather than with NOT_IMPLEMENTED: a client treats a failed
// flush as data loss.
func (c *conn) flush(h header, body []byte) ([]byte, error) {
	if len(body) >= 24 {
		// [MS-SMB2] 3.3.5.11: an Open that is not found in THIS session and tree
		// is STATUS_FILE_CLOSED. Answering success for a handle that is not the
		// caller's would also say another session's handle exists.
		of := c.fileByID(h, body[8:])
		if of == nil {
			return errorResponse(h, statusFileClosed), nil
		}
		switch {
		case of.w != nil:
			defer of.share.changing()()
			if err := of.w.Sync(); err != nil {
				return errorResponse(h, statusFor(err, statusAccessDenied)), nil
			}
		case of.pipe == nil && !of.dir && !of.ro && of.share.fsys != nil:
			// A driver with no positional handle (hfsplus) writes whole
			// files, but may still hold what it accepted until the volume
			// is synced (hfsplus_durability lazy or mounted): the flush is
			// the client's request that it be on the medium.
			if vs, ok := of.share.fsys.(volumeSyncer); ok {
				defer of.share.changing()()
				if err := vs.Sync(); err != nil {
					return errorResponse(h, statusFor(err, statusIOError)), nil
				}
			}
		}
	}
	return simpleResponse(h, statusSuccess, 4), nil
}

// The fallback that rewrites a whole file (a driver with neither positional
// writes nor Truncate) materialises the file at its new size, so the size the
// CLIENT asks for decides the allocation. The bounds are go-filesystems/nfs's
// for the same path: growth past the current end is limited -- a client
// writes ahead of the end by a few blocks at most -- and so is the file.
const (
	fallbackMaxGrowth = 8 << 20
	fallbackMaxSize   = 1 << 30
)

// errFallbackTooLarge is a growth the fallback refuses; statusFor reports it
// as STATUS_DISK_FULL, as it does EFBIG from a driver.
var errFallbackTooLarge = errors.New("smb: the file would grow past what rewriting it whole can hold")

// fallbackGrowth refuses an end that the whole-file fallback cannot afford.
// ⛔ Before it, a WRITE at offset 2^62 or a SET_INFO end-of-file of 2^38 was a
// make() sized by the client: a runtime panic, or an allocation that took the
// server down. cur is the current length.
func fallbackGrowth(cur, end int64) error {
	if end > cur && (end-cur > fallbackMaxGrowth || end > fallbackMaxSize) {
		return errFallbackTooLarge
	}
	return nil
}

// statusFor maps a driver's error onto the status a client reads. The default
// is the caller's, because what "not found" means depends on what was asked.
func statusFor(err error, fallback uint32) uint32 {
	switch {
	case err == nil:
		return statusSuccess
	case errors.Is(err, errFallbackTooLarge):
		return statusDiskFull
	case errors.Is(err, os.ErrNotExist):
		return statusObjectNameNotFound
	case errors.Is(err, os.ErrExist):
		return statusObjectNameCollision
	case errors.Is(err, os.ErrPermission):
		return statusAccessDenied
	case isDiskFull(err):
		return statusDiskFull
	case errors.Is(err, io.EOF):
		return statusEndOfFile
	default:
		return fallback
	}
}

// isDiskFull reports whether err is the filesystem saying it has no room --
// no space, no quota left, or a file grown past what it allows -- however
// many layers of wrapping a driver put around the errno.
func isDiskFull(err error) bool {
	for _, target := range diskFullErrnos {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
