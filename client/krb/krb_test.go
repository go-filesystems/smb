package krb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/krb5"
	jasn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

const testRealm = "EXAMPLE.ORG"

// enc writes the big-endian MIT ccache encoding (version 4).
type enc []byte

func (e *enc) u16(n int)     { *e = binary.BigEndian.AppendUint16(*e, uint16(n)) }
func (e *enc) u32(n int)     { *e = binary.BigEndian.AppendUint32(*e, uint32(n)) }
func (e *enc) data(b []byte) { e.u32(len(b)); *e = append(*e, b...) }
func (e *enc) princ(name ...string) {
	e.u32(1)
	e.u32(len(name))
	e.data([]byte(testRealm))
	for _, n := range name {
		e.data([]byte(n))
	}
}

// ccacheBytes is a ccache for user holding one credential for cifs/fs.example.org.
func ccacheBytes(t *testing.T, user string, ticket []byte) []byte {
	t.Helper()
	var e enc
	e = append(e, 5, 4)
	e.u16(0)
	e.princ(user)
	e.princ(user)
	e.princ("cifs", "fs.example.org")
	e.u16(18)
	e.data(make([]byte, 32))
	now := int(time.Now().Unix())
	e.u32(now - 60)
	e.u32(now - 60)
	e.u32(now + 3600)
	e.u32(now + 3600)
	e = append(e, 0)
	e.u32(0)
	e.u32(0)
	e.u32(0)
	e.data(ticket)
	e.data(nil)
	return e
}

func write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const testConf = `# comment
[libdefaults]
 default_realm = EXAMPLE.ORG
 dns_lookup_kdc = false

[realms]
 EXAMPLE.ORG = {
  kdc = kdc1.example.org:88
  kdc = "kdc2.example.org"
  admin_server = kdc1.example.org
  nested = {
   kdc = ignored.example.org
  }
 }
 OTHER.ORG = {
  kdc = other.example.org
 }
`

func TestParseConfig(t *testing.T) {
	c := parseConfig([]byte(testConf))
	if c.defaultRealm != testRealm {
		t.Errorf("default realm %q", c.defaultRealm)
	}
	got := strings.Join(c.kdcs[testRealm], ",")
	if got != "kdc1.example.org:88,kdc2.example.org" {
		t.Errorf("kdcs of %s: %q", testRealm, got)
	}
	if got := strings.Join(c.kdcs["OTHER.ORG"], ","); got != "other.example.org" {
		t.Errorf("kdcs of OTHER.ORG: %q", got)
	}
	if len(c.kdcs["nested"]) != 0 {
		t.Error("a kdc line of a nested group was taken")
	}
	if c := parseConfig([]byte("}}}\n[realms\nx = {\n")); c == nil {
		t.Error("garbage gave no config")
	}
}

func TestLoadConfigErrors(t *testing.T) {
	if _, err := loadConfig(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("an absent krb5.conf was read")
	}
	big := write(t, "big.conf", []byte(strings.Repeat("#", maxConf+1)))
	if _, err := loadConfig(big); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("an oversized krb5.conf: %v", err)
	}
	// Absent: the open error itself, not a read of nothing.
	if _, err := loadConfig(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an absent krb5.conf: %v", err)
	}
	// A directory opens but cannot be read: the read error names the path.
	dir := t.TempDir()
	if _, err := loadConfig(dir); err == nil || !strings.Contains(err.Error(), dir) {
		t.Errorf("a directory as krb5.conf: %v", err)
	}
	t.Setenv("KRB5_CONFIG", write(t, "k.conf", []byte(testConf)))
	c, err := loadConfig("")
	if err != nil || c.defaultRealm != testRealm {
		t.Errorf("KRB5_CONFIG: %v %v", c, err)
	}
}

func TestCCachePathFollowsKRB5CCNAME(t *testing.T) {
	t.Setenv("KRB5CCNAME", "FILE:/x/y")
	if p := ccachePath(); p != "/x/y" {
		t.Errorf("FILE: prefix: %q", p)
	}
	t.Setenv("KRB5CCNAME", "/x/z")
	if p := ccachePath(); p != "/x/z" {
		t.Errorf("bare path: %q", p)
	}
	t.Setenv("KRB5CCNAME", "")
	if p := ccachePath(); !strings.HasPrefix(p, "/tmp/krb5cc_") {
		t.Errorf("default: %q", p)
	}
}

func TestFromCCache(t *testing.T) {
	conf := write(t, "k.conf", []byte(testConf))
	cc := write(t, "cc", ccacheBytes(t, "alice", []byte{1}))
	a, err := FromCCache(cc, conf)
	if err != nil {
		t.Fatal(err)
	}
	if a.realm != testRealm || a.Tickets == nil {
		t.Errorf("realm %q, tickets %v", a.realm, a.Tickets)
	}
	for name, path := range map[string]string{
		"absent":    filepath.Join(t.TempDir(), "absent"),
		"garbage":   write(t, "g", []byte("not a ccache")),
		"truncated": write(t, "t", ccacheBytes(t, "alice", []byte{1})[:30]),
		"not FILE":  "KEYRING:persistent:1000",
	} {
		if _, err := FromCCache(path, conf); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The FILE-only refusal is its own, and an absolute path holding a colon
	// is a file, not a cache type.
	if _, err := FromCCache("KEYRING:persistent:1000", conf); err == nil || !strings.Contains(err.Error(), "only FILE") {
		t.Errorf("a KEYRING cache: %v", err)
	}
	colon := filepath.Join(t.TempDir(), "a:b")
	if _, err := FromCCache(colon, conf); err == nil || strings.Contains(err.Error(), "only FILE") {
		t.Errorf("an absolute path with a colon was taken for a cache type: %v", err)
	}
	// A cache that names no principal.
	var e enc
	e = append(e, 5, 4)
	e.u16(0)
	e.u32(1)
	e.u32(1)
	e.data(nil)
	e.data([]byte("alice"))
	if _, err := FromCCache(write(t, "norealm", e), conf); err == nil || !strings.Contains(err.Error(), "no principal") {
		t.Errorf("a cache with no realm: %v", err)
	}
	if _, err := FromCCache(cc, filepath.Join(t.TempDir(), "absent.conf")); err == nil {
		t.Error("an absent krb5.conf was accepted")
	}
}

func TestFromKeytab(t *testing.T) {
	conf := write(t, "k.conf", []byte(testConf))
	kt := keytab.New()
	if err := kt.AddEntry("alice", testRealm, "secret", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	a, err := FromKeytab(write(t, "kt", b), "alice", "", conf)
	if err != nil {
		t.Fatal(err)
	}
	if a.realm != testRealm || a.user != "alice" {
		t.Errorf("realm %q user %q", a.realm, a.user)
	}
	if _, err := FromKeytab(write(t, "bad", []byte("nope")), "alice", testRealm, conf); err == nil {
		t.Error("a garbage keytab was accepted")
	}
}

func TestInitiatorHostRefusals(t *testing.T) {
	a := &Authenticator{}
	for _, h := range []string{"", "192.0.2.1", "[2001:db8::1]", "::1"} {
		if _, err := a.Initiator(h); err == nil {
			t.Errorf("host %q made a service principal", h)
		}
	}
	i, err := a.Initiator("fs.example.org")
	if err != nil || i.(*Initiator).TargetSPN != "cifs/fs.example.org" {
		t.Errorf("name: %v %v", i, err)
	}
	a.SPN = "cifs/other"
	if i, err := a.Initiator(""); err != nil || i.(*Initiator).TargetSPN != "cifs/other" {
		t.Errorf("SPN override: %v %v", i, err)
	}
}

func TestInitSecContextRefusals(t *testing.T) {
	if _, err := (&Initiator{}).InitSecContext(); err == nil {
		t.Error("no authenticator")
	}
	if _, err := (&Initiator{Auth: &Authenticator{}}).InitSecContext(); err == nil {
		t.Error("no target")
	}
	// No client, no ccache: nothing to get a ticket with.
	if _, err := (&Initiator{Auth: &Authenticator{}, TargetSPN: "cifs/x"}).InitSecContext(); err == nil {
		t.Error("an empty Authenticator started a context")
	}
	// A realm without a kdc line cannot build a client.
	a := &Authenticator{conf: parseConfig([]byte("[realms]\n")), realm: testRealm}
	_, err := (&Initiator{Auth: a, TargetSPN: "cifs/x"}).InitSecContext()
	if err == nil || !strings.Contains(err.Error(), "kdc") {
		t.Errorf("a realm with no kdc: %v", err)
	}
}

// refused asserts that InitSecContext of a over cifs/x fails with a message
// holding want: the guard that refused it, not another one further down.
func refused(t *testing.T, name string, a *Authenticator, want string) {
	t.Helper()
	_, err := (&Initiator{Auth: a, TargetSPN: "cifs/x"}).InitSecContext()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: want an error holding %q, got %v", name, want, err)
	}
}

func TestServiceTicketRefusals(t *testing.T) {
	cl, err := krb5.NewClient(krb5.ClientConfig{Realm: testRealm, KDCs: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	// A realm krb5 refuses cannot make a client: the error is the client's.
	bad := &Authenticator{conf: parseConfig([]byte("[realms]\nA@B = {\n kdc = k\n}\n")), realm: "A@B"}
	refused(t, "invalid realm", bad, "invalid realm")
	if bad.Client != nil {
		t.Error("a refused client was kept")
	}
	// A TGT the client cannot use: the TGS error is wrapped with the service.
	tgt := &krb5.Credential{Server: krb5.PrincipalName{Realm: testRealm, NameType: 2, Name: []string{"krbtgt", testRealm}}}
	refused(t, "TGS", &Authenticator{Client: cl, TGT: tgt}, "service ticket for cifs/x")
	// A cache without the ticket nor a TGT.
	alice := krb5.PrincipalName{Realm: testRealm, NameType: 1, Name: []string{"alice"}}
	cc := &krb5.CCache{Version: 4, Default: alice}
	refused(t, "no TGT in the cache", &Authenticator{Client: cl, Tickets: cc, realm: testRealm}, "no usable TGT")
	// A keytab login the KDC does not answer.
	kt := keytab.New()
	if err := kt.AddEntry("alice", testRealm, "secret", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	a, err := FromKeytab(write(t, "kt", b), "alice", testRealm, write(t, "k.conf", []byte(testConf)))
	if err != nil {
		t.Fatal(err)
	}
	a.Client = cl
	refused(t, "keytab login", a, "keytab login")
	// A keytab renews a TGT that ends within the minute, and only that one:
	// the expired one is dropped (the login is tried), the live one is used.
	a.TGT = &krb5.Credential{Server: tgt.Server, EndTime: time.Now().Add(30 * time.Second)}
	refused(t, "expiring keytab TGT", a, "keytab login")
	a.TGT = &krb5.Credential{Server: tgt.Server, EndTime: time.Now().Add(time.Hour)}
	refused(t, "live keytab TGT", a, "service ticket for cifs/x")
	// A TGT given by the caller is never replaced, expired or not.
	exp := &krb5.Credential{Server: tgt.Server, EndTime: time.Now().Add(-time.Hour)}
	refused(t, "caller TGT", &Authenticator{Client: cl, TGT: exp}, "service ticket for cifs/x")
	// Neither a TGT, a cache nor a keytab.
	refused(t, "nothing", &Authenticator{Client: cl}, "no ticket-granting ticket")
	// Nothing to build a client from: no conf, or a conf without a realm.
	refused(t, "empty", &Authenticator{}, "no Kerberos client")
	refused(t, "conf without realm", &Authenticator{conf: parseConfig(nil)}, "no Kerberos client")
	refused(t, "realm without conf", &Authenticator{realm: testRealm}, "no Kerberos client")
	// No authenticator, with a target: the nil check, not a nil dereference.
	if _, err := (&Initiator{TargetSPN: "cifs/x"}).InitSecContext(); err == nil || !strings.Contains(err.Error(), "no Kerberos client") {
		t.Errorf("no authenticator: %v", err)
	}
}

func TestStateRefusals(t *testing.T) {
	i := &Initiator{}
	if i.Complete() || i.SessionKey() != nil || i.Sum([]byte("x")) != nil {
		t.Error("an unstarted context claims to be complete")
	}
	if _, err := i.AcceptSecContext([]byte{1}); err == nil || !strings.Contains(err.Error(), "no context is waiting") {
		t.Errorf("a token before InitSecContext: %v", err)
	}
	// Started but no AP-REQ made (the ticket failed): still nothing waits.
	if _, err := (&Initiator{started: true}).AcceptSecContext([]byte{1}); err == nil || !strings.Contains(err.Error(), "no context is waiting") {
		t.Errorf("a token with no AP-REQ sent: %v", err)
	}
	if err := i.VerifyMIC([]byte("x"), []byte("y")); err == nil || !strings.Contains(err.Error(), "no context") {
		t.Errorf("a MIC before the context is complete: %v", err)
	}
	if err := i.VerifyMIC([]byte("x"), []byte("y")); err == nil {
		t.Error("a MIC before the context is complete")
	}
}

// started is an Initiator past InitSecContext, over a ticket minted here.
func started(t *testing.T) *Initiator {
	in, _, _ := startedWith(t)
	return in
}

func startedWith(t *testing.T) (*Initiator, []byte, *keytab.Keytab) {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("cifs/fs.example.org", testRealm, "svc-secret", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	start, end := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "cifs/fs.example.org")
	tkt, key, err := messages.NewTicket(cname, testRealm, sname, testRealm, types.NewKrbFlags(), kt, 18, 1, start, start, end, end)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := tkt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	client := krb5.PrincipalName{Realm: testRealm, NameType: 1, Name: []string{"alice"}}
	cc := &krb5.CCache{Version: 4, Default: client, Credentials: []krb5.Credential{{
		Client: client,
		Server: krb5.PrincipalName{Realm: testRealm, NameType: 2, Name: []string{"cifs", "fs.example.org"}},
		Key:    krb5.Key{EType: key.KeyType, Value: key.KeyValue}, StartTime: start, EndTime: end, Ticket: tb,
	}}}
	cl, err := krb5.NewClient(krb5.ClientConfig{Realm: testRealm, KDCs: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	in := &Initiator{Auth: &Authenticator{Client: cl, Tickets: cc}, TargetSPN: "cifs/fs.example.org"}
	tok, err := in.InitSecContext()
	if err != nil || len(tok) == 0 {
		t.Fatalf("InitSecContext: %v", err)
	}
	if _, err := in.InitSecContext(); err == nil {
		t.Fatal("a context was started twice")
	}
	return in, tok, kt
}

// complete is an Initiator whose context an acceptor built here has answered,
// with the acceptor's subkey; sub is that key, to make the acceptor's MICs.
func complete(t *testing.T) (in *Initiator, sub types.EncryptionKey) {
	t.Helper()
	in, tok, kt := startedWith(t)
	var kt5 spnego.KRB5Token
	if err := kt5.Unmarshal(tok); err != nil || !kt5.IsAPReq() {
		t.Fatalf("the AP-REQ does not parse: %v", err)
	}
	ok, _, err := service.VerifyAPREQ(&kt5.APReq, service.NewSettings(kt,
		service.KeytabPrincipal("cifs/fs.example.org"), service.DecodePAC(false)))
	if err != nil || !ok {
		t.Fatalf("the AP-REQ does not verify: %v", err)
	}
	sess := kt5.APReq.Ticket.DecryptedEncPart.Key
	et, err := crypto.GetEtype(sess.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	sub, err = types.GenerateEncryptionKey(et)
	if err != nil {
		t.Fatal(err)
	}
	part := messages.EncAPRepPart{CTime: kt5.APReq.Authenticator.CTime, Cusec: kt5.APReq.Authenticator.Cusec, Subkey: sub, SequenceNumber: 1}
	eb, err := jasn1.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	eb = asn1tools.AddASNAppTag(eb, asnAppTag.EncAPRepPart)
	ed, err := crypto.GetEncryptedData(eb, sess, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := jasn1.Marshal(messages.APRep{PVNO: iana.PVNO, MsgType: msgtype.KRB_AP_REP, EncPart: ed})
	if err != nil {
		t.Fatal(err)
	}
	rb = asn1tools.AddASNAppTag(rb, asnAppTag.APREP)
	oid, _ := jasn1.Marshal(gssapi.OIDKRB5.OID())
	rep := asn1tools.AddASNAppTag(append(append(oid, 0x02, 0x00), rb...), 0)
	if _, err := in.AcceptSecContext(rep); err != nil {
		t.Fatalf("a valid AP-REP was refused: %v", err)
	}
	return in, sub
}

func TestCompleteContext(t *testing.T) {
	in, sub := complete(t)
	if !in.Complete() {
		t.Fatal("the context is not complete")
	}
	if !bytes.Equal(in.SessionKey(), sub.KeyValue) {
		t.Error("the context key is not the acceptor's subkey")
	}
	// A second AP-REP is refused: the context is done.
	if _, err := in.AcceptSecContext([]byte{1}); err == nil || !strings.Contains(err.Error(), "no context is waiting") {
		t.Errorf("a second token: %v", err)
	}
	// The initiator's MIC is a real token over the message (16-byte header, then
	// the checksum), and an empty message is one too.
	for _, msg := range [][]byte{[]byte("negotiate"), nil} {
		mic := in.Sum(msg)
		if len(mic) <= 16 || mic[0] != 0x04 || mic[1] != 0x04 {
			t.Errorf("Sum(%q) = %x", msg, mic)
		}
	}
	// The acceptor's MIC verifies, with its payload and no other.
	msg := []byte("session setup response")
	tk := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor | gssapi.MICTokenFlagAcceptorSubkey, SndSeqNum: 0, Payload: msg}
	if err := tk.SetChecksum(sub, keyusage.GSSAPI_ACCEPTOR_SIGN); err != nil {
		t.Fatal(err)
	}
	mic, err := tk.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := in.VerifyMIC(msg, mic); err != nil {
		t.Errorf("the acceptor's MIC was refused: %v", err)
	}
	if err := in.VerifyMIC([]byte("other"), mic); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("a MIC over another message: %v", err)
	}
	if err := in.VerifyMIC(nil, mic); err == nil {
		t.Error("a MIC over nothing was taken for one over a message")
	}
}

func TestAcceptSecContextRefusals(t *testing.T) {
	for name, tok := range map[string][]byte{
		"empty":   nil,
		"garbage": []byte("garbage"),
		"short":   {0x60, 0x03, 0x06, 0x01, 0x00},
	} {
		in := started(t)
		if _, err := in.AcceptSecContext(tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if in.Complete() || in.SessionKey() != nil {
			t.Errorf("%s: a refused reply completed the context", name)
		}
	}
}

func FuzzAcceptSecContext(f *testing.F) {
	f.Add([]byte{0x60, 0x03, 0x06, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, tok []byte) {
		in := started(t)
		if _, err := in.AcceptSecContext(tok); err == nil {
			t.Fatal("a fuzzed token completed the context")
		}
	})
}
