package krb

import (
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func newKey(t *testing.T) types.EncryptionKey {
	t.Helper()
	et, err := crypto.GetEtype(etypeID.AES256_CTS_HMAC_SHA1_96)
	if err != nil {
		t.Fatal(err)
	}
	k, err := types.GenerateEncryptionKey(et)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// apRep is an AP-REP token an acceptor holding sess would send for an
// authenticator sent at ct/cusec, with an optional subkey.
func apRep(t *testing.T, sess types.EncryptionKey, ct time.Time, cusec int, sub *types.EncryptionKey) []byte {
	t.Helper()
	part := messages.EncAPRepPart{CTime: ct, Cusec: cusec}
	if sub != nil {
		part.Subkey = *sub
	}
	return apRepOf(t, sess, appTag(t, 27, part), msgtype.KRB_AP_REP)
}

// appTag is v as an APPLICATION n explicit wrapper around its SEQUENCE.
func appTag(t *testing.T, n int, v any) []byte {
	t.Helper()
	seq, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	b, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: n, IsCompound: true, Bytes: seq})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func apRepOf(t *testing.T, sess types.EncryptionKey, plain []byte, mt int) []byte {
	t.Helper()
	ed, err := crypto.GetEncryptedData(plain, sess, keyusage.AP_REP_ENCPART, 1)
	if err != nil {
		t.Fatal(err)
	}
	rep := messages.APRep{PVNO: 5, MsgType: mt, EncPart: ed}
	return gssToken(tokIDAPRep, appTag(t, 15, rep))
}

func started(t *testing.T) (*Initiator, types.EncryptionKey, time.Time) {
	t.Helper()
	sess := newKey(t)
	ct := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	return &Initiator{started: true, sess: sess, auth: types.Authenticator{CTime: ct, Cusec: 77}}, sess, ct
}

func wantErr(t *testing.T, what string, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("%s: %v, want an error holding %q", what, err, text)
	}
}

func TestAcceptSecContextStates(t *testing.T) {
	i := &Initiator{}
	_, err := i.AcceptSecContext(gssToken(tokIDAPRep, nil))
	wantErr(t, "not started", err, "no context is waiting")
	i, _, _ = started(t)
	i.done = true
	_, err = i.AcceptSecContext(gssToken(tokIDAPRep, nil))
	wantErr(t, "done", err, "no context is waiting")
	i, _, _ = started(t)
	_, err = i.AcceptSecContext([]byte("junk"))
	wantErr(t, "junk", err, "not a GSS-API token")
	_, err = i.AcceptSecContext(gssToken(tokIDError, []byte{0}))
	wantErr(t, "garbage KRB-ERROR", err, "error token")
	_, err = i.AcceptSecContext(gssToken([2]byte{4, 4}, nil))
	wantErr(t, "unknown id", err, "is not an AP-REP")
}

func TestAcceptSecContextAPRep(t *testing.T) {
	i, sess, ct := started(t)
	_, err := i.AcceptSecContext(gssToken(tokIDAPRep, []byte{1, 2}))
	wantErr(t, "garbage AP-REP", err, "krb: AP-REP:")

	_, err = i.AcceptSecContext(apRep(t, newKey(t), ct, 77, nil))
	wantErr(t, "another key", err, "does not decrypt")

	_, err = i.AcceptSecContext(apRepOf(t, sess, []byte{1, 2, 3}, msgtype.KRB_AP_REP))
	wantErr(t, "garbage plaintext", err, "krb: AP-REP:")

	_, err = i.AcceptSecContext(apRepOf(t, sess, []byte{1, 2, 3}, msgtype.KRB_AS_REP))
	wantErr(t, "wrong message type", err, "krb: AP-REP:")

	_, err = i.AcceptSecContext(apRep(t, sess, ct.Add(2*time.Second), 77, nil))
	wantErr(t, "another time", err, "does not answer")
	_, err = i.AcceptSecContext(apRep(t, sess, ct, 78, nil))
	wantErr(t, "another cusec", err, "does not answer")

	bad := types.EncryptionKey{KeyType: 99, KeyValue: []byte{1}}
	_, err = i.AcceptSecContext(apRep(t, sess, ct, 77, &bad))
	wantErr(t, "unknown subkey type", err, "acceptor's subkey")
	if i.done {
		t.Error("a refused AP-REP completed the context")
	}

	// no subkey: the initiator's own stays the context key
	i.auth.SubKey = newKey(t)
	i.ctxKey = i.auth.SubKey
	if _, err := i.AcceptSecContext(apRep(t, sess, ct, 77, nil)); err != nil {
		t.Fatal(err)
	}
	if !i.Complete() || i.acc || string(i.SessionKey()) != string(i.auth.SubKey.KeyValue) {
		t.Errorf("done=%v acc=%v", i.done, i.acc)
	}

	// a subkey: it replaces ours, and the MIC flags follow it
	j, sess, ct := started(t)
	sub := newKey(t)
	// the time is read at second precision: a sub-second part must not matter
	if _, err := j.AcceptSecContext(apRep(t, sess, ct.Add(300*time.Millisecond), 77, &sub)); err != nil {
		t.Fatal(err)
	}
	if !j.acc || string(j.SessionKey()) != string(sub.KeyValue) || j.micFlags() != gssapi.MICTokenFlagAcceptorSubkey {
		t.Errorf("acc=%v", j.acc)
	}
	if _, err := j.AcceptSecContext(apRep(t, sess, ct, 77, nil)); err == nil {
		t.Error("a second AP-REP was taken")
	}
}

func TestSumVerifyMICRefusals(t *testing.T) {
	key := newKey(t)
	i := &Initiator{ctxKey: key}
	if i.Sum([]byte("x")) != nil || i.SessionKey() != nil {
		t.Error("an unfinished context signed or leaked its key")
	}
	wantErr(t, "no context", i.VerifyMIC(nil, nil), "no context")

	i.done = true
	if b := i.Sum(nil); b == nil || string(i.SessionKey()) != string(key.KeyValue) {
		t.Error("a nil message must be signed as an empty one")
	}
	// the key returned is a copy
	sk := i.SessionKey()
	sk[0] ^= 0xff
	if string(i.SessionKey()) != string(key.KeyValue) {
		t.Error("the context key is aliased")
	}

	// a key of a type with no cipher cannot sign
	bad := &Initiator{done: true, ctxKey: types.EncryptionKey{KeyType: 99, KeyValue: []byte{1}}}
	if bad.Sum([]byte("x")) != nil {
		t.Error("signed with a key of an unknown type")
	}

	// the acceptor's MIC over an empty message, a nil one being the same
	am := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor, Payload: []byte{}}
	if err := am.SetChecksum(key, keyusage.GSSAPI_ACCEPTOR_SIGN); err != nil {
		t.Fatal(err)
	}
	ab, err := am.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := i.VerifyMIC(nil, ab); err != nil {
		t.Errorf("a MIC over nothing: %v", err)
	}
	wantErr(t, "short", i.VerifyMIC(nil, ab[:4]), "shorter than header")
	wantErr(t, "wrong key type", bad.VerifyMIC(nil, ab), "krb:")
	wantErr(t, "corrupt", i.VerifyMIC([]byte("other"), ab), "does not verify")
	wantErr(t, "from an initiator", i.VerifyMIC(nil, mustMIC(t, key, 0)), "")
}

func mustMIC(t *testing.T, key types.EncryptionKey, flags byte) []byte {
	t.Helper()
	m := gssapi.MICToken{Flags: flags, Payload: []byte{}}
	if err := m.SetChecksum(key, keyusage.GSSAPI_INITIATOR_SIGN); err != nil {
		t.Fatal(err)
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
