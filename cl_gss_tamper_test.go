package smb_test

import (
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/go-filesystems/go-smb2"

	fssmb "github.com/go-filesystems/smb"
)

// The generic client authentication drives a multi-leg SPNEGO exchange
// ([MS-SMB2] 3.2.5.3, RFC 4178). Its refusals answer a server that misbehaves,
// and the in-repo server does not misbehave: a relay between the two rewrites
// one SESSION_SETUP response on its way to the client, and the test asserts the
// refusal by its text, so that a refusal made by something else further on does
// not stand for it.

const hdrLen = 64 // the SMB2 header

// tamper rewrites the nth (from 0) SESSION_SETUP response, a whole SMB2 message.
// Returning nil closes the connection instead.
type tamper func(n int, msg []byte) []byte

// relay is a TCP relay in front of the rig, tampering with its responses.
func relay(t *testing.T, r *krbRig, fn tamper) *krbRig {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go relayConn(c, r.addr, fn)
		}
	}()
	cp := *r
	cp.addr = ln.Addr().String()
	return &cp
}

func relayConn(c net.Conn, upstream string, fn tamper) {
	defer c.Close()
	s, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	defer s.Close()
	go func() { io.Copy(s, c); s.Close() }()
	n := 0
	for {
		var h [4]byte
		if _, err := io.ReadFull(s, h[:]); err != nil {
			return
		}
		msg := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
		if _, err := io.ReadFull(s, msg); err != nil {
			return
		}
		// A SESSION_SETUP response of an SMB2 (not transform) message.
		if len(msg) >= hdrLen+8 && msg[0] == 0xFE && binary.LittleEndian.Uint16(msg[12:]) == 1 {
			if msg = fn(n, msg); msg == nil {
				return
			}
			n++
		}
		out := append([]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}, msg...)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// withSec replaces the security buffer of a SESSION_SETUP response.
func withSec(msg, sec []byte) []byte {
	out := append([]byte(nil), msg[:hdrLen+8]...)
	binary.LittleEndian.PutUint16(out[hdrLen+4:], hdrLen+8)
	binary.LittleEndian.PutUint16(out[hdrLen+6:], uint16(len(sec)))
	return append(out, sec...)
}

func negState(n byte) []byte { return []byte{0xA0, 0x03, 0x0A, 0x01, n} }

// ntlm is an initiator that completes against the rig's NTLM.
func ntlm() *smb2.NTLMInitiator {
	return &smb2.NTLMInitiator{User: "alice", Password: "hunter2", TargetSPN: "cifs/" + krbHost}
}

type badOID struct{ *smb2.NTLMInitiator }

func (badOID) OID() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{} }

type badAccept struct{ *smb2.NTLMInitiator }

func (badAccept) AcceptSecContext([]byte) ([]byte, error) { return nil, errors.New("accept boom") }

type incomplete struct{ *smb2.NTLMInitiator }

func (incomplete) Complete() bool { return false }

type noSum struct{ *smb2.NTLMInitiator }

func (noSum) Sum([]byte) []byte { return nil }

type badVerify struct{ *smb2.NTLMInitiator }

func (badVerify) VerifyMIC(msg, mic []byte) error { return errors.New("mic boom") }

type noKey struct{ *smb2.NTLMInitiator }

func (noKey) SessionKey() []byte { return nil }

func TestClientGSSRefusals(t *testing.T) {
	otherMech := []byte{0xA1, 0x04, 0x06, 0x02, 0x2a, 0x03}
	for _, tc := range []struct {
		name string
		in   func() fssmb.GSSInitiator
		fn   tamper
		want string
	}{
		{"an OID that does not encode", func() fssmb.GSSInitiator { return badOID{ntlm()} }, nil, "the initiator's OID"},
		{"the connection ends at a leg", ntlmInit, func(n int, m []byte) []byte { return nil }, "EOF"},
		{"a response too short to parse", ntlmInit, func(n int, m []byte) []byte { return m[:hdrLen+4] }, "short"},
		{"a security buffer that is no NegTokenResp", ntlmInit, func(n int, m []byte) []byte {
			if n == 0 {
				return withSec(m, []byte{1, 2})
			}
			return m
		}, "not a NegTokenResp"},
		{"a mechanism that was not offered", ntlmInit, onLeg(0, gssResp(negState(1), otherMech)), "was not offered"},
		{"the server rejects", ntlmInit, onLeg(0, gssResp(negState(2))), "LOGON_FAILURE"},
		// A rejection is final whatever the SMB status says: the client sends no
		// further leg (here the status is SUCCESS, which would otherwise be read as
		// "ended without accepting").
		{"the server rejects with success status", ntlmInit, func(n int, m []byte) []byte {
			if n == 0 {
				binary.LittleEndian.PutUint32(m[8:], 0)
				return withSec(m, gssResp(negState(2)))
			}
			return m
		}, "LOGON_FAILURE"},
		{"a mechListMIC the initiator rejects", func() fssmb.GSSInitiator { return badVerify{ntlm()} }, nil, "mechListMIC is wrong"},
		{"the initiator fails on the server's token", func() fssmb.GSSInitiator { return badAccept{ntlm()} }, nil, "accept boom"},
		{"success without acceptance", ntlmInit, onLeg(1, gssResp(negState(1))), "without accepting the context"},
		{"success the initiator has not completed", func() fssmb.GSSInitiator { return incomplete{ntlm()} }, nil, "has not completed"},
		{"an initiator that cannot make the MIC", func() fssmb.GSSInitiator { return noSum{ntlm()} }, nil, "cannot make the mechListMIC"},
		{"more processing with nothing to answer", ntlmInit, onLeg(0, gssResp(negState(1))), "sent nothing to answer"},
		{"an initiator with no key", func() fssmb.GSSInitiator { return noKey{ntlm()} }, nil, "no session key"},
		{"a guest session", ntlmInit, func(n int, m []byte) []byte {
			if n == 1 {
				m[hdrLen+2] = 1
			}
			return m
		}, "guest or anonymous"},
		{"a final response signed wrongly", ntlmInit, func(n int, m []byte) []byte {
			if n == 1 {
				m[48] ^= 1
			}
			return m
		}, "not correctly signed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.srv.AddUser("alice", "hunter2")
			pr := r
			if tc.fn != nil {
				pr = relay(t, r, tc.fn)
			}
			c, err := dialGSS(t, pr, tc.in())
			if err == nil {
				c.Logoff(ctx10(t))
				t.Fatal("the exchange was accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refused, but not for the reason: %q does not contain %q", err, tc.want)
			}
		})
	}
}

func ntlmInit() fssmb.GSSInitiator { return ntlm() }

// onLeg replaces the security buffer of the nth response with sec; a response
// that was the last one keeps its status, the others are "more processing".
func onLeg(leg int, sec []byte) tamper {
	return func(n int, m []byte) []byte {
		if n == leg {
			return withSec(m, sec)
		}
		return m
	}
}
