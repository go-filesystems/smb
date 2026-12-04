package smb_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	fssmb "github.com/go-filesystems/smb"
)

// Dialects 2.1, 3.0 and 3.0.2 end to end (issue 94). Since v0.22.0 removed
// go-smb2 the in-house client speaks 3.1.1 only; the test seam OfferDialect
// (export_test.go) makes it offer one lower dialect, and the whole exchange
// -- NEGOTIATE, SESSION_SETUP, TREE_CONNECT, CREATE, WRITE, READ, CLOSE -- runs
// against the in-repo server.
//
// The judge is NOT the code under test. The client and the server share the
// key-derivation and signing functions, so an error in them would be
// symmetrical and the exchange would still succeed. A tap on the socket
// records every frame instead, and this file checks each one from the
// specification with its own code: [MS-SMB2] 3.1.4.2 (key derivation, labels
// and contexts written out as literals here), 3.1.4.1 (HMAC-SHA256 on 2.1,
// AES-128-CMAC on 3.0 and 3.0.2) and 3.1.4.3 (AES-128-CCM, with the
// TRANSFORM_HEADER of 2.2.41).

type tapConn struct {
	net.Conn
	mu       sync.Mutex
	in, out  []byte // what the client received, what it sent
	negReply []byte
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	t.mu.Lock()
	t.in = append(t.in, p[:n]...)
	t.mu.Unlock()
	return n, err
}

func (t *tapConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.out = append(t.out, p...)
	t.mu.Unlock()
	return t.Conn.Write(p)
}

// frames splits a captured byte stream at its 4-byte length prefixes.
func frames(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var fs [][]byte
	for len(b) > 0 {
		if len(b) < 4 {
			t.Fatalf("a truncated length prefix: %d bytes left", len(b))
		}
		n := int(binary.BigEndian.Uint32(b))
		if 4+n > len(b) {
			t.Fatalf("a frame of %d bytes, %d captured", n, len(b)-4)
		}
		fs = append(fs, b[4:4+n])
		b = b[4+n:]
	}
	return fs
}

// refKDF is NIST SP 800-108 in counter mode with HMAC-SHA256 ([MS-SMB2] 3.1.4.2:
// i = 1, the label with its zero, a zero separator, the context, L in bits).
func refKDF(key []byte, label, ctx string, bits int) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte{0, 0, 0, 1})
	h.Write([]byte(label))
	h.Write([]byte{0})
	h.Write([]byte(ctx))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(bits)))
	return h.Sum(nil)[:bits/8]
}

// refCMAC is RFC 4493, written out again here.
func refCMAC(key, msg []byte) []byte {
	blk, _ := aes.NewCipher(key)
	dbl := func(in []byte) []byte {
		out := make([]byte, 16)
		carry := byte(0)
		for i := 15; i >= 0; i-- {
			out[i] = in[i]<<1 | carry
			carry = in[i] >> 7
		}
		if carry != 0 {
			out[15] ^= 0x87
		}
		return out
	}
	l := make([]byte, 16)
	blk.Encrypt(l, l)
	k1 := dbl(l)
	k2 := dbl(k1)
	n := (len(msg) + 15) / 16
	complete := n > 0 && len(msg)%16 == 0
	if n == 0 {
		n = 1
	}
	last := make([]byte, 16)
	if complete {
		copy(last, msg[(n-1)*16:])
		for i := range last {
			last[i] ^= k1[i]
		}
	} else {
		rem := msg[(n-1)*16:]
		copy(last, rem)
		last[len(rem)] = 0x80
		for i := range last {
			last[i] ^= k2[i]
		}
	}
	x := make([]byte, 16)
	for i := 0; i < n-1; i++ {
		for j := range x {
			x[j] ^= msg[i*16+j]
		}
		blk.Encrypt(x, x)
	}
	for j := range x {
		x[j] ^= last[j]
	}
	blk.Encrypt(x, x)
	return x
}

// refSigned checks one SMB2 message's signature for the dialect, from the spec.
func refSigned(d uint16, key, msg []byte) bool {
	if len(msg) < 64 {
		return false
	}
	want := msg[48:64]
	z := append([]byte(nil), msg...)
	clear(z[48:64])
	var got []byte
	if d == 0x0210 {
		m := hmac.New(sha256.New, key)
		m.Write(z)
		got = m.Sum(nil)[:16]
	} else {
		got = refCMAC(key, z)
	}
	return bytes.Equal(want, got)
}

func TestLowerDialectsEndToEnd(t *testing.T) {
	type tc struct {
		name    string
		d       uint16
		encrypt bool
		sign    string
	}
	cases := []tc{
		{"2.1 signed", 0x0210, false, "HMAC-SHA256"},
		{"3.0 signed", 0x0300, false, "AES-128-CMAC"},
		{"3.0 encrypted", 0x0300, true, "AES-128-CMAC"},
		{"3.0.2 signed", 0x0302, false, "AES-128-CMAC"},
		{"3.0.2 encrypted", 0x0302, true, "AES-128-CMAC"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr, srv := serve(t)
			fs := newMemFS(false)
			if err := srv.Share("disk", fs); err != nil {
				t.Fatal(err)
			}
			nc, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			tap := &tapConn{Conn: nc}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			o := fssmb.OfferDialect(fssmb.ClientOptions{User: "alice", Password: "hunter2", Host: "127.0.0.1", AllowUnencrypted: !c.encrypt}, c.d)
			cc, err := fssmb.ClientDial(ctx, tap, o)
			if err != nil {
				t.Fatal(err)
			}
			if cc.Dialect() != c.d || cc.Signing() != c.sign || cc.Encrypted() != c.encrypt {
				t.Fatalf("dialect %#x signing %s encrypted %v", cc.Dialect(), cc.Signing(), cc.Encrypted())
			}
			if c.encrypt && cc.CipherName() != "AES-128-CCM" {
				t.Fatalf("cipher %s", cc.CipherName())
			}
			sh, err := cc.Mount(ctx, "disk")
			if err != nil {
				t.Fatal(err)
			}
			// CREATE, WRITE, READ, CLOSE, and the directory and delete paths.
			payload := bytes.Repeat([]byte("dialect-payload-"), 8192) // 128 KiB: two credits
			if err := sh.WriteFile(ctx, "f.bin", payload); err != nil {
				t.Fatal(err)
			}
			f, err := sh.Open(ctx, "f.bin")
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if n, err := f.ReadAt(got, 0); n != len(payload) || (err != nil && n != len(payload)) || !bytes.Equal(got, payload) {
				t.Fatalf("read back %d bytes, err %v", n, err)
			}
			f.Close()
			if st, err := sh.Stat(ctx, "f.bin"); err != nil || st.Size != int64(len(payload)) {
				t.Fatalf("stat %+v %v", st, err)
			}
			if es, err := sh.ReadDir(ctx, ""); err != nil || len(es) != 1 || es[0].Name != "f.bin" {
				t.Fatalf("readdir %+v %v", es, err)
			}
			if c.d >= 0x0300 {
				// 3.0 and 3.0.2 clients validate the negotiate after the tree
				// connect (2.2.31.4); the server repeats what it answered.
				caps, guid, sm, dia, err := sh.TestValidateNegotiate(ctx, false)
				if err != nil || dia != c.d || sm&1 == 0 || guid == ([16]byte{}) || caps&0x40 == 0 {
					t.Fatalf("validate: caps %#x guid %x mode %#x dialect %#x err %v", caps, guid, sm, dia, err)
				}
			}
			if err := sh.Remove(ctx, "f.bin"); err != nil {
				t.Fatal(err)
			}
			cc.Logoff(ctx)

			// The keys, from the specification and the session key alone.
			sk := cc.SessionKey()
			var signKey []byte
			if c.d == 0x0210 {
				signKey = sk // 3.1.4.2: before 3.0 the session key signs
			} else {
				signKey = refKDF(sk, "SMB2AESCMAC\x00", "SmbSign\x00", 128)
			}
			if !bytes.Equal(cc.SigningKey(), signKey) {
				t.Fatalf("the client's signing key %x is not the specified %x", cc.SigningKey(), signKey)
			}

			tap.mu.Lock()
			sent, recv := frames(t, tap.out), frames(t, tap.in)
			tap.mu.Unlock()

			// NEGOTIATE, as the server answered it.
			nr := recv[0]
			if string(nr[:4]) != "\xfeSMB" || binary.LittleEndian.Uint16(nr[12:]) != 0 || binary.LittleEndian.Uint32(nr[8:]) != 0 {
				t.Fatalf("the first reply is not a NEGOTIATE success: % x", nr[:16])
			}
			nb := nr[64:]
			if binary.LittleEndian.Uint16(nb[4:]) != c.d {
				t.Errorf("the server chose dialect %#x", binary.LittleEndian.Uint16(nb[4:]))
			}
			if binary.LittleEndian.Uint16(nb[6:]) != 0 {
				t.Error("negotiate contexts in a pre-3.1.1 answer")
			}
			if enc := binary.LittleEndian.Uint32(nb[24:])&0x40 != 0; enc != (c.d >= 0x0300) {
				t.Errorf("the encryption capability is %v on %#x", enc, c.d)
			}

			var ek, dk []byte
			if c.encrypt {
				ek = refKDF(sk, "SMB2AESCCM\x00", "ServerIn \x00", 128) // client to server
				dk = refKDF(sk, "SMB2AESCCM\x00", "ServerOut\x00", 128) // server to client
			}
			open := func(fr, key []byte) []byte {
				t.Helper()
				if len(fr) <= 52 || string(fr[:4]) != "\xfdSMB" {
					t.Fatalf("a message that is not a TRANSFORM_HEADER on an encrypted session: % x", fr[:min(len(fr), 8)])
				}
				a, err := fssmb.NewCCM(key)
				if err != nil {
					t.Fatal(err)
				}
				sealed := append(append([]byte(nil), fr[52:]...), fr[4:20]...) // ciphertext then the tag from Signature
				plain, err := a.Open(nil, fr[20:31], sealed, fr[20:52])
				if err != nil {
					t.Fatalf("a message is not AES-128-CCM under the specified key: %v", err)
				}
				if int(binary.LittleEndian.Uint32(fr[36:])) != len(plain) {
					t.Fatalf("OriginalMessageSize %d, plaintext %d", binary.LittleEndian.Uint32(fr[36:]), len(plain))
				}
				return plain
			}
			signed := 0
			audit := func(dir string, fs [][]byte, key []byte) {
				for i, fr := range fs {
					if i == 0 && dir == "reply" {
						continue // the NEGOTIATE answer, checked above
					}
					msg := fr
					setup := false
					if string(fr[:4]) == "\xfdSMB" {
						msg = open(fr, key)
					} else if c.encrypt && !(binary.LittleEndian.Uint16(fr[12:]) == 1 || binary.LittleEndian.Uint16(fr[12:]) == 0) {
						t.Fatalf("a %s message %d went in the clear on an encrypted session", dir, i)
					}
					cmd := binary.LittleEndian.Uint16(msg[12:])
					if cmd == 0 || (cmd == 1 && binary.LittleEndian.Uint32(msg[16:])&8 == 0) {
						setup = true // NEGOTIATE, and the SESSION_SETUP legs before the key exists
					}
					if setup {
						continue
					}
					if string(fr[:4]) == "\xfdSMB" {
						continue // encrypted: the AEAD is the integrity check
					}
					if binary.LittleEndian.Uint32(msg[16:])&8 == 0 {
						t.Errorf("%s %d (command %d) is not signed", dir, i, cmd)
						continue
					}
					if !refSigned(c.d, signKey, msg) {
						t.Errorf("%s %d (command %d) does not carry the signature the specification gives", dir, i, cmd)
						continue
					}
					signed++
				}
			}
			audit("request", sent, ek)
			audit("reply", recv, dk)
			if !c.encrypt && signed < 10 {
				t.Errorf("only %d signed messages were checked", signed)
			}
			if c.encrypt && signed != 0 {
				// the final SESSION_SETUP response is signed even on an
				// encrypted session; nothing else is in the clear.
				t.Logf("%d signed messages in the clear", signed)
			}
		})
	}
}

// A negotiate that does not match what the client sent is an attack
// ([MS-SMB2] 3.3.5.15.12): the server ends the connection, without an answer
// the man in the middle could relay. On 3.1.1 the request is not allowed at all.
func TestValidateNegotiateInfo(t *testing.T) {
	for _, d := range []uint16{0x0300, 0x0302} {
		addr, srv := serve(t)
		if err := srv.Share("disk", newMemFS(false)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cc, err := dialOwnOpts(ctx, addr, fssmb.OfferDialect(fssmb.ClientOptions{User: "alice", Password: "hunter2", AllowUnencrypted: true}, d))
		if err != nil {
			t.Fatal(err)
		}
		sh, err := cc.Mount(ctx, "disk")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := sh.TestValidateNegotiate(ctx, true); err == nil {
			t.Errorf("%#x: a tampered VALIDATE_NEGOTIATE_INFO was answered", d)
		}
		cc.Close()
		cancel()
	}
	addr, srv := serve(t)
	if err := srv.Share("disk", newMemFS(false)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cc, err := dialOwn(ctx, addr, "alice", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	sh, err := cc.Mount(ctx, "disk")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := sh.TestValidateNegotiate(ctx, false); err == nil {
		t.Error("3.1.1: VALIDATE_NEGOTIATE_INFO was answered")
	}
}

// TestLegacyNegotiateRefusesWhatTheResponseGotWrong holds the refusals of the
// 2.1/3.0/3.0.2 NEGOTIATE, one edit of the server's answer each, and the
// answers that must still be accepted.
func TestLegacyNegotiateRefusesWhatTheResponseGotWrong(t *testing.T) {
	dial := func(d uint16, plain bool, edit func(m []byte) []byte) error {
		addr, _ := serve(t)
		nc, err := net.Dial("tcp", rewriteProxy(t, addr, only(0, edit)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		o := fssmb.OfferDialect(fssmb.ClientOptions{User: "alice", Password: "hunter2", Host: "127.0.0.1", AllowUnencrypted: plain}, d)
		cc, err := fssmb.ClientDial(ctx, nc, o)
		if err == nil {
			cc.Close()
		} else {
			nc.Close()
		}
		return err
	}
	same := func(m []byte) []byte { return m }
	for _, d := range []uint16{0x0210, 0x0300, 0x0302} {
		// the server drops the connection instead of answering
		// (the transport's error itself, not a complaint about an empty message)
		if err := dial(d, true, func(m []byte) []byte { return nil }); err == nil || strings.Contains(err.Error(), "shorter than its structure") {
			t.Errorf("dialect %#x: a dropped connection gave %v, want the transport's error", d, err)
		}
		wantErr(t, "status", dial(d, true, func(m []byte) []byte { put32(m, 8, 0xC0000022); return m }), "NEGOTIATE")
		wantErr(t, "truncated", dial(d, true, func(m []byte) []byte { return m[:64+10] }), "shorter than its structure")
		wantErr(t, "another dialect", dial(d, true, func(m []byte) []byte { put16(m, 64+4, 0x0311); return m }), "which was not offered")
		wantErr(t, "contexts", dial(d, true, func(m []byte) []byte { put16(m, 64+6, 1); return m }), "negotiate contexts")
		wantErr(t, "does not sign", dial(d, true, func(m []byte) []byte { put16(m, 64+2, 0); return m }), "does not sign")
		for _, sm := range []uint16{1, 2} {
			if err := dial(d, true, func(m []byte) []byte { put16(m, 64+2, sm); return m }); err != nil {
				t.Errorf("dialect %#x, security mode %d: %v", d, sm, err)
			}
		}
		if err := dial(d, true, same); err != nil {
			t.Errorf("dialect %#x: an honest answer was refused: %v", d, err)
		}
	}
	// the capability that selects CCM is what the server leaves out, and the
	// client then refuses unless it was told plain text is acceptable
	noEnc := func(m []byte) []byte { put32(m, 64+24, binary.LittleEndian.Uint32(m[64+24:])&^0x40); return m }
	for _, d := range []uint16{0x0300, 0x0302} {
		wantErr(t, "no encryption", dial(d, false, noEnc), fssmb.ErrEncryptionRequired.Error())
		if err := dial(d, true, noEnc); err != nil {
			t.Errorf("dialect %#x: AllowUnencrypted was ignored: %v", d, err)
		}
	}
	wantErr(t, "2.1 has no encryption", dial(0x0210, false, same), fssmb.ErrEncryptionRequired.Error())
}
