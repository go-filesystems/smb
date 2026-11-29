package krb

import (
	"bytes"
	"testing"
	"time"

	gclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const svcSPN = "cifs/fs.example.org"

// svcClient is a Kerberos client whose ticket cache already holds a service
// ticket for svcSPN, so no KDC is needed to start a context. alter changes the
// session key recorded for it (nil leaves the real one). The keytab and key
// returned are the service's.
func svcClient(t *testing.T, alter func(types.EncryptionKey) types.EncryptionKey) (*gclient.Client, *keytab.Keytab, types.EncryptionKey) {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(svcSPN, testRealm, "svc-secret", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tkt, key, err := messages.NewTicket(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), testRealm,
		types.NewPrincipalName(nametype.KRB_NT_SRV_INST, svcSPN), testRealm,
		types.NewKrbFlags(), kt, 18, 1, now, now, now.Add(time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tb, err := tkt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rec := key
	if alter != nil {
		rec = alter(key)
	}
	e := enc(ccacheBytes(t, "alice", true))
	e.princ("alice")
	e.princ("cifs", "fs.example.org")
	e.u16(int(rec.KeyType))
	e.data(rec.KeyValue)
	// authtime, starttime, endtime, renew_till
	for _, d := range []time.Duration{-time.Minute, -time.Minute, time.Hour, 2 * time.Hour} {
		e.u32(int(now.Add(d).Unix()))
	}
	e = append(e, 0)
	e = append(e, 0, 0, 0, 0)
	e.u32(0)
	e.u32(0)
	e.data(tb)
	e.data(nil)
	cc, err := ParseCCache(e)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.NewFromString(goodConf)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := gclient.NewFromCCache(cc, conf)
	if err != nil {
		t.Fatal(err)
	}
	return cl, kt, key
}

// The AP-REQ is what RFC 4121 section 4.1 and RFC 4120 section 5.5.1 say: the
// service can open the ticket, the authenticator names the client, the
// checksum carries the GSS flags and a subkey is offered.
func TestInitSecContextBuildsAPReq(t *testing.T) {
	cl, kt, svcKey := svcClient(t, nil)
	i := &Initiator{Client: cl, TargetSPN: svcSPN}
	tok, err := i.InitSecContext()
	if err != nil {
		t.Fatal(err)
	}
	if i.Complete() || i.SessionKey() != nil {
		t.Error("the context is complete before the AP-REP")
	}
	id, msg, err := splitToken(tok)
	if err != nil || id != tokIDAPReq {
		t.Fatalf("token id %x: %v", id, err)
	}
	var req messages.APReq
	if err := req.Unmarshal(msg); err != nil {
		t.Fatal(err)
	}
	if !types.IsFlagSet(&req.APOptions, flags.APOptionMutualRequired) {
		t.Error("mutual authentication was not requested")
	}
	if err := req.Ticket.DecryptEncPart(kt, nil); err != nil {
		t.Fatalf("the service cannot open the ticket: %v", err)
	}
	if !bytes.Equal(req.Ticket.DecryptedEncPart.Key.KeyValue, svcKey.KeyValue) {
		t.Fatal("the ticket carries another session key")
	}
	if err := req.DecryptAuthenticator(req.Ticket.DecryptedEncPart.Key); err != nil {
		t.Fatalf("the service cannot read the authenticator: %v", err)
	}
	a := req.Authenticator
	if a.CRealm != testRealm || a.CName.PrincipalNameString() != "alice" {
		t.Errorf("authenticator names %s@%s", a.CName.PrincipalNameString(), a.CRealm)
	}
	if len(a.SubKey.KeyValue) == 0 || a.SubKey.KeyType != svcKey.KeyType {
		t.Errorf("subkey type %d, %d bytes", a.SubKey.KeyType, len(a.SubKey.KeyValue))
	}
	if a.Cksum.CksumType != chksumtype.GSSAPI || len(a.Cksum.Checksum) != 24 || a.Cksum.Checksum[0] != 16 {
		t.Fatalf("checksum %d, % x", a.Cksum.CksumType, a.Cksum.Checksum)
	}
	// Bnd is 16 zero bytes, then the flags, little endian: deleg 0x1, mutual
	// 0x2, replay 0x4, sequence 0x8, conf 0x10, integ 0x20
	if !bytes.Equal(a.Cksum.Checksum[1:16], make([]byte, 15)) || !bytes.Equal(a.Cksum.Checksum[16:20], []byte{0, 0, 0, 0}) || !bytes.Equal(a.Cksum.Checksum[20:], []byte{0x3e, 0, 0, 0}) {
		t.Errorf("checksum % x", a.Cksum.Checksum)
	}
	if i.ctxKey.KeyType != a.SubKey.KeyType || !bytes.Equal(i.ctxKey.KeyValue, a.SubKey.KeyValue) {
		t.Error("until the acceptor answers, the context key is our subkey")
	}

	// the acceptor answers: the context completes with the key it chose
	sub := newKey(t)
	rep := apRep(t, req.Ticket.DecryptedEncPart.Key, a.CTime, a.Cusec, &sub)
	if _, err := i.AcceptSecContext(rep); err != nil {
		t.Fatal(err)
	}
	if !i.Complete() || !bytes.Equal(i.SessionKey(), sub.KeyValue) {
		t.Error("the context did not take the acceptor's subkey")
	}
}

func TestInitSecContextKeyRefusals(t *testing.T) {
	cl, _, _ := svcClient(t, func(k types.EncryptionKey) types.EncryptionKey {
		return types.EncryptionKey{KeyType: 99, KeyValue: k.KeyValue}
	})
	_, err := (&Initiator{Client: cl, TargetSPN: svcSPN}).InitSecContext()
	wantErr(t, "an unknown key type", err, "the service ticket key")

	cl, _, _ = svcClient(t, func(k types.EncryptionKey) types.EncryptionKey {
		return types.EncryptionKey{KeyType: k.KeyType, KeyValue: k.KeyValue[:3]}
	})
	_, err = (&Initiator{Client: cl, TargetSPN: svcSPN}).InitSecContext()
	wantErr(t, "a key of the wrong size", err, "krb: AP-REQ")
}
