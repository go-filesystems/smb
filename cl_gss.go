// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"bytes"
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
)

// The generic client authentication of the in-house engine: any GSS-API
// initiator (Kerberos, or NTLM from a library) driven through SPNEGO
// ([RFC 4178]) over SESSION_SETUP ([MS-SMB2] 3.2.4.2.3 and 3.2.5.3). The NTLM
// exchange of cl_ntlm.go keeps its own, faster path; this one is for everything
// else, and this module takes no Kerberos library for it: the initiator is the
// embedder's.

// GSSInitiator is the client side of a GSS-API security context. It has the
// method set of the Initiator interface of the Go SMB clients on purpose
// (go-smb2's, until v0.22.0): whatever implements that implements this.
//
// The engine calls InitSecContext once, then AcceptSecContext with each token
// the server sends back, then SessionKey when the server says the session is
// established. An initiator may also implement
//
//	Complete() bool                 reports that the context is established
//	VerifyMIC(msg, mic []byte) error  checks the server's mechListMIC
//
// Without Complete the context counts as established after the first
// AcceptSecContext, or when the server finishes without sending a token
// (Kerberos without mutual authentication). Without VerifyMIC a mechListMIC the
// server sends is not checked (the offered list has one mechanism, so there is
// nothing to be walked down to).
type GSSInitiator interface {
	// OID is the mechanism offered in the NegTokenInit.
	OID() asn1.ObjectIdentifier
	// InitSecContext returns the first token.
	InitSecContext() ([]byte, error)
	// AcceptSecContext consumes the server's token and returns the next one to
	// send, possibly empty.
	AcceptSecContext(sc []byte) ([]byte, error)
	// Sum is GSS_GetMIC: the mechListMIC over the list this client offered.
	Sum(bs []byte) []byte
	// SessionKey is the context's key, whole: the engine takes the first 16
	// bytes as Session.SessionKey and, for AES-256 ciphers, all of it as
	// Session.FullSessionKey ([MS-SMB2] 3.2.5.3.1).
	SessionKey() []byte
}

type gssComplete interface{ Complete() bool }
type gssVerifier interface{ VerifyMIC(msg, mic []byte) error }

// GSSError is a failure of the GSS initiator itself (no ticket, a bad AP-REP),
// as opposed to the server's refusal, which is a *StatusError.
type GSSError struct{ Err error }

func (e *GSSError) Error() string { return "smb: the initiator: " + e.Err.Error() }
func (e *GSSError) Unwrap() error { return e.Err }

// maxGSSLegs bounds the SESSION_SETUP round trips one authentication may take:
// a server that keeps answering "more processing" must not hold the client.
const maxGSSLegs = 8

// negState values of RFC 4178 section 4.2.2.
const (
	negAcceptCompleted  = 0
	negAcceptIncomplete = 1
	negReject           = 2
	negRequestMIC       = 3
)

// negResp is a parsed NegTokenResp.
type negResp struct {
	state    int    // -1 when absent
	mech     []byte // supportedMech, OID content bytes, nil when absent
	token    []byte // responseToken
	hasToken bool
	mic      []byte // mechListMIC
	hasMIC   bool
}

// parseNegTokenResp reads a NegTokenResp ([1] SEQUENCE of four optional tagged
// fields, RFC 4178 section 4.2.2). Every length is checked against the buffer,
// a field may appear once, and trailing bytes are an error.
func parseNegTokenResp(blob []byte) (negResp, error) {
	r := negResp{state: -1}
	inner, rest, err := derSplit(blob, 0xA1)
	if err != nil || len(rest) != 0 {
		return r, fmt.Errorf("%w: not a NegTokenResp", errNotSPNEGO)
	}
	seq, rest, err := derSplit(inner, 0x30)
	if err != nil || len(rest) != 0 {
		return r, fmt.Errorf("%w: a NegTokenResp is not a SEQUENCE", errNotSPNEGO)
	}
	var seen [4]bool
	for len(seq) > 0 {
		tag := seq[0]
		content, next, err := derSplit(seq, tag)
		if err != nil {
			return r, err
		}
		seq = next
		if tag < 0xA0 || tag > 0xA3 {
			return r, fmt.Errorf("%w: field %#02x in a NegTokenResp", errNotSPNEGO, tag)
		}
		i := tag - 0xA0
		if seen[i] {
			return r, fmt.Errorf("%w: field %#02x twice", errNotSPNEGO, tag)
		}
		seen[i] = true
		switch i {
		case 0:
			e, tail, err := derSplit(content, 0x0A)
			if err != nil || len(tail) != 0 || len(e) != 1 || e[0] > negRequestMIC {
				return r, fmt.Errorf("%w: bad negState", errNotSPNEGO)
			}
			r.state = int(e[0])
		case 1:
			o, tail, err := derSplit(content, 0x06)
			if err != nil || len(tail) != 0 {
				return r, fmt.Errorf("%w: bad supportedMech", errNotSPNEGO)
			}
			r.mech = o
		case 2:
			t, tail, err := derSplit(content, 0x04)
			if err != nil || len(tail) != 0 {
				return r, fmt.Errorf("%w: bad responseToken", errNotSPNEGO)
			}
			r.token, r.hasToken = t, true
		case 3:
			m, tail, err := derSplit(content, 0x04)
			if err != nil || len(tail) != 0 {
				return r, fmt.Errorf("%w: bad mechListMIC", errNotSPNEGO)
			}
			r.mic, r.hasMIC = m, true
		}
	}
	return r, nil
}

// gssInitToken is the NegTokenInit offering the one mechanism of types (a DER
// MechTypeList) with token as the optimistic mechToken (RFC 4178 4.2.1).
func gssInitToken(types, token []byte) []byte {
	b := derCtx(0, types)
	if len(token) > 0 {
		b = append(b, derCtx(2, derOctet(token))...)
	}
	return derApp(0, append(derOID(oidSPNEGO), derCtx(0, derSeq(b))...))
}

// gssRespToken is a NegTokenResp with an optional responseToken and mechListMIC.
func gssRespToken(token, mic []byte) []byte {
	var b []byte
	if len(token) > 0 {
		b = append(b, derCtx(2, derOctet(token))...)
	}
	if len(mic) > 0 {
		b = append(b, derCtx(3, derOctet(mic))...)
	}
	return derCtx(1, derSeq(b))
}

// sessionSetupGSS authenticates with c.o.GSS. It is the generic path of
// [MS-SMB2] 3.2.5.3: each response either asks for another leg (STATUS_MORE_
// PROCESSING_REQUIRED) or ends the exchange (success), the pre-authentication
// hash runs over every request and every response but the last, and the
// session key comes from the initiator.
func (c *ClientConn) sessionSetupGSS(ctx context.Context) error {
	g := c.o.GSS
	oid, err := asn1.Marshal(g.OID())
	if err != nil {
		return fmt.Errorf("smb: the initiator's OID: %w", err)
	}
	types := derSeq(oid) // the MechTypeList the mechListMIC covers
	tok, err := g.InitSecContext()
	if err != nil {
		return &GSSError{err}
	}
	pre := slices.Clone(c.preauth)
	sec := signingEnabled | signingRequired
	req := gssInitToken(types, tok)
	established := false // the initiator's context is complete
	sentMIC := false
	var r clResult
	for leg := 0; leg < maxGSSLegs; leg++ {
		r, err = c.roundTrip(ctx, cmdSessionSetup, 0, 1, clSessionSetupRequest(uint8(sec), req), &pre, false)
		if err != nil {
			return err
		}
		if r.h.status != statusMoreProcessing && r.h.status != statusSuccess {
			return &StatusError{"SESSION_SETUP", r.h.status}
		}
		c.mu.Lock()
		if c.sid == 0 {
			c.sid = r.h.sessionID
		}
		c.mu.Unlock()
		flags, secBuf, err := parseSessionSetupResp(r.msg)
		if err != nil {
			return err
		}
		var nr negResp
		nr.state = -1
		if len(secBuf) > 0 {
			if nr, err = parseNegTokenResp(secBuf); err != nil {
				return err
			}
		}
		if nr.mech != nil && !bytes.Equal(nr.mech, oid[2:]) {
			return errors.New("smb: the server chose a mechanism that was not offered")
		}
		if nr.state == negReject {
			return &StatusError{"SESSION_SETUP", statusLogonFailure}
		}
		var out []byte
		if nr.hasToken && len(nr.token) > 0 {
			if out, err = g.AcceptSecContext(nr.token); err != nil {
				return &GSSError{err}
			}
			established = true
		}
		cp, hasComplete := g.(gssComplete)
		if hasComplete {
			established = cp.Complete()
		}
		if r.h.status == statusSuccess {
			if nr.state != -1 && nr.state != negAcceptCompleted {
				return errors.New("smb: the server ended the session setup without accepting the context")
			}
			if !hasComplete {
				established = true // finished with nothing left to consume
			}
			if !established {
				return errors.New("smb: the server accepted a context the initiator has not completed")
			}
			return c.finishGSS(r, flags, g, nr, types, pre)
		}
		// More processing: answer with the next token and, once the context is
		// established, the mechListMIC (RFC 4178 section 5; [MS-SPNG] 3.1.5.1).
		var mic []byte
		if established && !sentMIC {
			if mic = g.Sum(types); len(mic) == 0 {
				return errors.New("smb: the initiator cannot make the mechListMIC")
			}
			sentMIC = true
		}
		if len(out) == 0 && mic == nil {
			if nr.state == negAcceptIncomplete && !nr.hasToken {
				return errors.New("smb: the server asked for more processing and sent nothing to answer")
			}
		}
		req = gssRespToken(out, mic)
	}
	return errors.New("smb: the server did not finish the authentication")
}

// finishGSS checks the final SESSION_SETUP response and installs the keys.
// flags are the SessionFlags the response already parsed.
func (c *ClientConn) finishGSS(r clResult, flags uint16, g GSSInitiator, nr negResp, types []byte, pre []byte) error {
	full := bytes.Clone(g.SessionKey())
	defer clear(full)
	if len(full) == 0 {
		return errors.New("smb: the initiator has no session key")
	}
	key := make([]byte, 16) // [MS-SMB2] 3.2.5.3.1: the first 16 bytes, zero-padded
	copy(key, full)
	defer clear(key)
	if flags&0x3 != 0 {
		return errors.New("smb: the server gave a guest or anonymous session, not an authenticated one")
	}
	sk := signingKeyFor(dialect311, key, pre)
	if !verifyMessage(c.sigAlg, sk, r.msg) {
		return errors.New("smb: the final SESSION_SETUP response is not correctly signed")
	}
	// RFC 4178 section 5: the server's mechListMIC is optional when the accepted
	// mechanism is the most preferred of both sides (ours is the only one
	// offered). One that is sent is checked when the initiator can.
	if nr.hasMIC {
		if v, ok := g.(gssVerifier); ok {
			if err := v.VerifyMIC(types, nr.mic); err != nil {
				return fmt.Errorf("smb: the server's mechListMIC is wrong: %w", err)
			}
		}
	}
	c.install(sk, key, full, pre, flags)
	return nil
}

// install puts the connection into its protected state: the signing key, and
// the cipher keys when the connection encrypts. keyKDF is the KDF input of the
// cipher keys: Session.SessionKey, or with an AES-256 cipher the whole key
// ([MS-SMB2] 3.2.5.3.1).
func (c *ClientConn) install(signKey, key, full, pre []byte, flags uint16) {
	kdfKey := key
	if c.cipherID != cipherNone && cipherKeyBits(c.cipherID) == 256 && len(full) > 0 {
		kdfKey = full
	}
	c.installKeys(signKey, kdfKey, pre, flags)
}
