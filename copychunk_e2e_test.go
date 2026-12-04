package smb_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"

	fssmb "github.com/go-filesystems/smb"
)

// Server-side copy and share enumeration through the in-house client and a real
// socket (issue 95), the end-to-end coverage go-smb2 gave until v0.22.0.
//
// Judged from the specification, not from the server's own constants:
// [MS-SMB2] 2.2.31 (FSCTL_SRV_REQUEST_RESUME_KEY, FSCTL_SRV_COPYCHUNK and
// _COPYCHUNK_WRITE, SRV_COPYCHUNK_COPY 2.2.31.1, SRV_COPYCHUNK_RESPONSE
// 2.2.32.1) and 3.3.5.15.6 (the limits: 256 chunks, 1 MiB a chunk, 16 MiB in
// all; INVALID_PARAMETER with the limits as the output; ACCESS_DENIED without
// the access bits), [MS-SRVS] 3.1.4.8 (NetrShareEnum, opnum 15) over
// [C706] DCE/RPC on the \PIPE\srvsvc named pipe of IPC$.

const (
	fsctlResumeKey  = 0x00140078
	fsctlCopyChunk  = 0x001440F2
	fsctlCopyWrite  = 0x001480F2
	fsctlPipeTrans  = 0x0011C017
	stSuccess       = 0
	stInvalidParam  = 0xC000000D
	stAccessDenied  = 0xC0000022
	stNameNotFound  = 0xC0000034
	accRead         = 0x1
	accWrite        = 0x2
	accReadAttrs    = 0x80
	dispOpenExist   = 1
	dispCreateNew   = 2
	maxChunks       = 256
	maxChunkBytes   = 1 << 20
	maxTotalBytes   = 16 << 20
	copyFixtureSize = 3<<20 + 12345
)

func srcPattern() []byte {
	b := make([]byte, copyFixtureSize)
	for i := range b {
		b[i] = byte(i*7 + i>>8 + i>>16)
	}
	return b
}

type copyEnv struct {
	ctx  context.Context
	addr string
	cc   *fssmb.ClientConn
	sh   *fssmb.ClientShare
	src  []byte
}

func newCopyEnv(t *testing.T) *copyEnv {
	t.Helper()
	addr, srv := serve(t)
	if err := srv.Share("disk", newMemFS(true)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cc, err := dialOwn(ctx, addr, "alice", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	sh, err := cc.Mount(ctx, "disk")
	if err != nil {
		t.Fatal(err)
	}
	e := &copyEnv{ctx: ctx, addr: addr, cc: cc, sh: sh, src: srcPattern()}
	if err := sh.WriteFile(ctx, "src.bin", e.src); err != nil {
		t.Fatal(err)
	}
	return e
}

// resumeKey opens src.bin with the access given and asks for its resume key.
func (e *copyEnv) resumeKey(t *testing.T, sh *fssmb.ClientShare, access uint32) (key [24]byte, id [16]byte) {
	t.Helper()
	id, err := sh.TestOpenID(e.ctx, "src.bin", access, dispOpenExist)
	if err != nil {
		t.Fatal(err)
	}
	st, out, err := sh.TestIoctl(e.ctx, fsctlResumeKey, id, nil, 32)
	// SRV_REQUEST_RESUME_KEY_RESPONSE ([MS-SMB2] 2.2.32.3): 24 key bytes, then a
	// ContextLength of zero.
	if err != nil || st != stSuccess || len(out) != 28 || binary.LittleEndian.Uint32(out[24:]) != 0 {
		t.Fatalf("resume key: status %#x, % x, %v", st, out, err)
	}
	copy(key[:], out)
	return key, id
}

// srvCopy is SRV_COPYCHUNK_COPY, as [MS-SMB2] 2.2.31.1 lays it out.
func srvCopy(key [24]byte, ch ...[3]uint64) []byte {
	b := append([]byte(nil), key[:]...)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(ch)))
	b = binary.LittleEndian.AppendUint32(b, 0)
	for _, c := range ch {
		b = binary.LittleEndian.AppendUint64(b, c[0])
		b = binary.LittleEndian.AppendUint64(b, c[1])
		b = binary.LittleEndian.AppendUint32(b, uint32(c[2]))
		b = binary.LittleEndian.AppendUint32(b, 0)
	}
	return b
}

func limitsOf(t *testing.T, what string, st uint32, out []byte) {
	t.Helper()
	if st != stInvalidParam {
		t.Errorf("%s: status %#x, want INVALID_PARAMETER", what, st)
		return
	}
	if len(out) != 12 || binary.LittleEndian.Uint32(out) != maxChunks || binary.LittleEndian.Uint32(out[4:]) != maxChunkBytes || binary.LittleEndian.Uint32(out[8:]) != maxTotalBytes {
		t.Errorf("%s: the limits in the output are % x, want 256, 1 MiB, 16 MiB", what, out)
	}
}

func TestServerSideCopyEndToEnd(t *testing.T) {
	e := newCopyEnv(t)
	key, srcID := e.resumeKey(t, e.sh, accRead|accReadAttrs)

	// Three chunks with unaligned offsets, the last one running past the end of
	// the source: only what exists is copied (3.3.5.15.6).
	n := uint64(len(e.src))
	chunks := [][3]uint64{{0, 0, 1 << 20}, {1<<20 + 17, 1<<20 + 17, 1 << 20}, {n - 100, n - 100, 400}}
	wantTotal := uint32(1<<20 + 1<<20 + 100)

	dstID, err := e.sh.TestOpenID(e.ctx, "dst.bin", accRead|accWrite, dispCreateNew)
	if err != nil {
		t.Fatal(err)
	}
	st, out, err := e.sh.TestIoctl(e.ctx, fsctlCopyChunk, dstID, srvCopy(key, chunks...), 12)
	if err != nil || st != stSuccess || len(out) != 12 {
		t.Fatalf("COPYCHUNK: status %#x, %d bytes, %v", st, len(out), err)
	}
	if w, cb, tb := binary.LittleEndian.Uint32(out), binary.LittleEndian.Uint32(out[4:]), binary.LittleEndian.Uint32(out[8:]); w != 3 || cb != 0 || tb != wantTotal {
		t.Errorf("SRV_COPYCHUNK_RESPONSE: chunks %d, chunk bytes %d, total %d; want 3, 0, %d", w, cb, tb, wantTotal)
	}
	e.sh.TestCloseID(e.ctx, dstID)

	got := make([]byte, len(e.src))
	f, err := e.sh.Open(e.ctx, "dst.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if st, err := e.sh.Stat(e.ctx, "dst.bin"); err != nil || st.Size != int64(len(e.src)) {
		t.Fatalf("the target is %+v (%v), want %d bytes", st, err, len(e.src))
	}
	f.ReadAt(got, 0)
	cover := func(a, b uint64) {
		if !bytes.Equal(got[a:b], e.src[a:b]) {
			t.Errorf("bytes [%d,%d) of the target differ from the source", a, b)
		}
	}
	cover(0, 1<<20)
	cover(1<<20+17, 2<<20+17)
	cover(n-100, n)
	// What no chunk named was not copied: the gap is zeros.
	if bytes.Equal(got[2<<20+17+10:2<<20+17+1000], e.src[2<<20+17+10:2<<20+17+1000]) {
		t.Error("a range no chunk named was copied")
	}

	// COPYCHUNK_WRITE asks for no read access to the target.
	wID, err := e.sh.TestOpenID(e.ctx, "dstw.bin", accWrite, dispCreateNew)
	if err != nil {
		t.Fatal(err)
	}
	if st, out, err := e.sh.TestIoctl(e.ctx, fsctlCopyWrite, wID, srvCopy(key, [3]uint64{5, 0, 1000}), 12); err != nil || st != stSuccess || binary.LittleEndian.Uint32(out[8:]) != 1000 {
		t.Fatalf("COPYCHUNK_WRITE on a write-only target: status %#x %v", st, err)
	}
	// COPYCHUNK does: ACCESS_DENIED for a target not opened for reading.
	if st, _, err := e.sh.TestIoctl(e.ctx, fsctlCopyChunk, wID, srvCopy(key, [3]uint64{5, 0, 1000}), 12); err != nil || st != stAccessDenied {
		t.Errorf("COPYCHUNK on a write-only target: status %#x %v, want ACCESS_DENIED", st, err)
	}
	e.sh.TestCloseID(e.ctx, wID)
	e.sh.TestCloseID(e.ctx, srcID)
}

func TestServerSideCopyLimitsAndRefusals(t *testing.T) {
	e := newCopyEnv(t)
	key, srcID := e.resumeKey(t, e.sh, accRead|accReadAttrs)
	dstID, err := e.sh.TestOpenID(e.ctx, "dst.bin", accRead|accWrite, dispCreateNew)
	if err != nil {
		t.Fatal(err)
	}
	do := func(in []byte, maxOut uint32) (uint32, []byte) {
		t.Helper()
		st, out, err := e.sh.TestIoctl(e.ctx, fsctlCopyChunk, dstID, in, maxOut)
		if err != nil {
			t.Fatal(err)
		}
		return st, out
	}

	// Over the limits: refused, with the limits in the output.
	many := make([][3]uint64, maxChunks+1)
	for i := range many {
		many[i] = [3]uint64{0, 0, 1}
	}
	st, out := do(srvCopy(key, many...), 12)
	limitsOf(t, "257 chunks", st, out)
	st, out = do(srvCopy(key, [3]uint64{0, 0, maxChunkBytes + 1}), 12)
	limitsOf(t, "a chunk of 1 MiB + 1", st, out)
	seventeen := make([][3]uint64, 17)
	for i := range seventeen {
		seventeen[i] = [3]uint64{0, 0, maxChunkBytes}
	}
	st, out = do(srvCopy(key, seventeen...), 12)
	limitsOf(t, "17 MiB in all", st, out)
	st, out = do(srvCopy(key, [3]uint64{0, 0, 0}), 12)
	limitsOf(t, "a zero-length chunk", st, out)
	st, out = do(make([]byte, 31), 12)
	limitsOf(t, "an input shorter than SRV_COPYCHUNK_COPY", st, out)
	// The limits themselves are allowed: 256 chunks of 1 byte, one of 1 MiB.
	if st, _ := do(srvCopy(key, many[:maxChunks]...), 12); st != stSuccess {
		t.Errorf("256 chunks: status %#x, want success", st)
	}
	if st, _ := do(srvCopy(key, [3]uint64{0, 0, maxChunkBytes}), 12); st != stSuccess {
		t.Errorf("one chunk of 1 MiB: status %#x, want success", st)
	}

	// An output buffer that cannot hold the 12-byte response.
	if st, _ := do(srvCopy(key, [3]uint64{0, 0, 1}), 8); st != stInvalidParam {
		t.Errorf("MaxOutputResponse 8: status %#x, want INVALID_PARAMETER", st)
	}
	// A key that names no open.
	bad := key
	bad[3] ^= 0xFF
	if st, _ := do(srvCopy(bad, [3]uint64{0, 0, 1}), 12); st != stNameNotFound {
		t.Errorf("an unknown resume key: status %#x, want OBJECT_NAME_NOT_FOUND", st)
	}
	// A source opened without FILE_READ_DATA.
	attrID, err := e.sh.TestOpenID(e.ctx, "src.bin", accReadAttrs, dispOpenExist)
	if err != nil {
		t.Fatal(err)
	}
	_, o, err := e.sh.TestIoctl(e.ctx, fsctlResumeKey, attrID, nil, 32)
	if err != nil || len(o) != 28 {
		t.Fatalf("resume key of an attributes-only open: %v", err)
	}
	var k2 [24]byte
	copy(k2[:], o)
	if st, _ := do(srvCopy(k2, [3]uint64{0, 0, 1}), 12); st != stAccessDenied {
		t.Errorf("a source without FILE_READ_DATA: status %#x, want ACCESS_DENIED", st)
	}
	// A target opened for reading only.
	roID, err := e.sh.TestOpenID(e.ctx, "dst.bin", accRead, dispOpenExist)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, err := e.sh.TestIoctl(e.ctx, fsctlCopyChunk, roID, srvCopy(key, [3]uint64{0, 0, 1}), 12); err != nil || st != stAccessDenied {
		t.Errorf("a target without write access: status %#x %v, want ACCESS_DENIED", st, err)
	}
	// Another session cannot name this session's open.
	cc2, err := dialOwn(e.ctx, e.addr, "alice", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	defer cc2.Close()
	sh2, err := cc2.Mount(e.ctx, "disk")
	if err != nil {
		t.Fatal(err)
	}
	d2, err := sh2.TestOpenID(e.ctx, "dst.bin", accRead|accWrite, dispOpenExist)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, err := sh2.TestIoctl(e.ctx, fsctlCopyChunk, d2, srvCopy(key, [3]uint64{0, 0, 1}), 12); err != nil || st != stNameNotFound {
		t.Errorf("another session's key: status %#x %v, want OBJECT_NAME_NOT_FOUND", st, err)
	}
	// A directory as the target is not a file.
	if err := e.sh.TestMkdir(e.ctx, "d"); err != nil {
		t.Fatal(err)
	}
	dirID, err := e.sh.TestOpenDirID(e.ctx, "d", accRead|accWrite)
	if err != nil {
		t.Fatal(err)
	}
	const stInvalidDevice = 0xC0000010
	if st, _, err := e.sh.TestIoctl(e.ctx, fsctlCopyChunk, dirID, srvCopy(key, [3]uint64{0, 0, 1}), 12); err != nil || st != stInvalidDevice {
		t.Errorf("a directory as the target: status %#x %v, want INVALID_DEVICE_REQUEST", st, err)
	}
	// An append-only target is writable for COPYCHUNK_WRITE (which reads nothing
	// of it) and refused for COPYCHUNK, which wants FILE_READ_DATA as well.
	const accAppend = 0x4
	apID, err := e.sh.TestOpenID(e.ctx, "dst.bin", accAppend, dispOpenExist)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, err := e.sh.TestIoctl(e.ctx, fsctlCopyChunk, apID, srvCopy(key, [3]uint64{0, 0, 1}), 12); err != nil || st != stAccessDenied {
		t.Errorf("append-only target, COPYCHUNK: status %#x %v, want ACCESS_DENIED", st, err)
	}
	if st, _, err := e.sh.TestIoctl(e.ctx, fsctlCopyWrite, apID, srvCopy(key, [3]uint64{0, 0, 1}), 12); err != nil || st != stSuccess {
		t.Errorf("append-only target, COPYCHUNK_WRITE: status %#x %v, want success", st, err)
	}
	e.sh.TestCloseID(e.ctx, srcID)
}

// NetrShareEnum over \PIPE\srvsvc ([MS-SRVS] 3.1.4.8, opnum 15), the call
// `smbutil view`, Explorer and the Finder make: TREE_CONNECT to IPC$, CREATE
// "srvsvc", FSCTL_PIPE_TRANSCEIVE a DCE/RPC BIND and then the request.
func TestShareEnumerationEndToEnd(t *testing.T) {
	addr, srv := serve(t)
	for _, n := range []string{"alpha", "beta"} {
		if err := srv.Share(n, newMemFS(false)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cc, err := dialOwn(ctx, addr, "alice", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ipc, err := cc.Mount(ctx, "IPC$")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ipc.TestOpenID(ctx, "srvsvc", 0x12019F, dispOpenExist)
	if err != nil {
		t.Fatal(err)
	}
	// C706 12.6.3.1 bind: one context, srvsvc 3.0 over NDR 2.0.
	bind := make([]byte, 72)
	bind[0], bind[1], bind[2], bind[3] = 5, 0, 11, 3
	binary.LittleEndian.PutUint32(bind[4:], 0x10)
	binary.LittleEndian.PutUint16(bind[8:], 72)
	binary.LittleEndian.PutUint32(bind[12:], 1)
	binary.LittleEndian.PutUint16(bind[16:], 4280)
	binary.LittleEndian.PutUint16(bind[18:], 4280)
	binary.LittleEndian.PutUint32(bind[24:], 1)
	binary.LittleEndian.PutUint16(bind[30:], 1)
	copy(bind[32:], []byte{0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88}) // 4b324fc8-1670-01d3-1278-5a47bf6ee188
	binary.LittleEndian.PutUint16(bind[48:], 3)
	copy(bind[52:], []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}) // NDR 8a885d04-1ceb-11c9-9fe8-08002b104860
	binary.LittleEndian.PutUint32(bind[68:], 2)
	st, ack, err := ipc.TestIoctl(ctx, fsctlPipeTrans, id, bind, 4280)
	if err != nil || st != stSuccess || len(ack) < 24 || ack[2] != 12 {
		t.Fatalf("bind: status %#x, %d bytes, type %v, %v", st, len(ack), ack, err)
	}
	for _, level := range []uint32{0, 1} {
		stub := binary.LittleEndian.AppendUint32(nil, 0) // ServerName: null
		stub = binary.LittleEndian.AppendUint32(stub, level)
		stub = binary.LittleEndian.AppendUint32(stub, level) // the union switch
		stub = binary.LittleEndian.AppendUint32(stub, 0)     // InfoStruct: null container
		stub = binary.LittleEndian.AppendUint32(stub, 0xFFFFFFFF)
		stub = binary.LittleEndian.AppendUint32(stub, 0) // ResumeHandle: null
		req := make([]byte, 24)
		req[0], req[1], req[2], req[3] = 5, 0, 0, 3
		binary.LittleEndian.PutUint32(req[4:], 0x10)
		binary.LittleEndian.PutUint16(req[8:], uint16(24+len(stub)))
		binary.LittleEndian.PutUint32(req[12:], 2)
		binary.LittleEndian.PutUint32(req[16:], uint32(len(stub)))
		binary.LittleEndian.PutUint16(req[22:], 15) // NetrShareEnum
		st, rep, err := ipc.TestIoctl(ctx, fsctlPipeTrans, id, append(req, stub...), 4280)
		if err != nil || st != stSuccess || len(rep) < 48 || rep[2] != 2 {
			t.Fatalf("level %d: status %#x, %d bytes, %v", level, st, len(rep), err)
		}
		names := decodeShares(t, rep, level)
		want := []string{"alpha", "beta", "IPC$"}
		if len(names) != len(want) {
			t.Fatalf("level %d: shares %v, want %v", level, names, want)
		}
		for i := range want {
			if names[i] != want[i] {
				t.Errorf("level %d: shares %v, want %v", level, names, want)
				break
			}
		}
	}
}

// decodeShares reads a NetrShareEnum response PDU from [MS-SRVS] 2.2.4.x and NDR
// ([C706] 14), independently of the server's encoder.
func decodeShares(t *testing.T, b []byte, level uint32) []string {
	t.Helper()
	s := b[24:]
	if binary.LittleEndian.Uint32(s) != level || binary.LittleEndian.Uint32(s[4:]) != level {
		t.Fatalf("the reply is for level %d/%d, asked %d", binary.LittleEndian.Uint32(s), binary.LittleEndian.Uint32(s[4:]), level)
	}
	count := int(binary.LittleEndian.Uint32(s[12:]))
	row := 4
	if level == 1 {
		row = 12
	}
	// Layout: level, switch, container ptr, EntriesRead, array ptr, MaxCount, rows, strings.
	off := 24 + count*row
	var names []string
	str := func() string {
		n := int(binary.LittleEndian.Uint32(s[off+8:]))
		u := make([]uint16, n-1)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(s[off+12+2*i:])
		}
		off = (off + 12 + 2*n + 3) &^ 3
		return string(utf16.Decode(u))
	}
	for range count {
		names = append(names, str())
		if level == 1 {
			str()
		}
	}
	return names
}
