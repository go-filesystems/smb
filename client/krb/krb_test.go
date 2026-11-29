package krb

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestGSSTokenRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 100, 127, 128, 255, 256, 5000, 70000} {
		msg := bytes.Repeat([]byte{0xab}, n)
		id, got, err := splitToken(gssToken(tokIDAPReq, msg))
		if err != nil || id != tokIDAPReq || !bytes.Equal(got, msg) {
			t.Fatalf("n=%d: id=%x len=%d err=%v", n, id, len(got), err)
		}
	}
}

func TestSplitTokenRefusals(t *testing.T) {
	good := gssToken(tokIDAPRep, []byte{1, 2, 3})
	ms := append([]byte{}, good...)
	ms[7] = 0x82 // the MS-KRB5 OID is accepted too
	if _, _, err := splitToken(ms); err != nil {
		t.Errorf("the MS-KRB5 OID: %v", err)
	}
	type refusal struct {
		b    []byte
		text string
	}
	bad := map[string]refusal{
		"empty":         {nil, "not a GSS-API token"},
		"one byte":      {[]byte{0x60}, "not a GSS-API token"},
		"wrong tag":     {append([]byte{0x61}, good[1:]...), "not a GSS-API token"},
		"short length":  {[]byte{0x60, 0x82}, "bad token length"},
		"zero count":    {[]byte{0x60, 0x80, 0, 0}, "bad token length"},
		"long length":   {[]byte{0x60, 0x84, 0, 0, 0, 1, 0}, "bad token length"},
		"mismatch":      {append(append([]byte{}, good...), 0), "does not match"},
		"no oid":        {[]byte{0x60, 0x03, 0x04, 0x01, 0x00}, "no mechanism OID"},
		"one byte body": {[]byte{0x60, 0x01, 0x06}, "no mechanism OID"},
		"oid overrun":   {[]byte{0x60, 0x04, 0x06, 0x7f, 0x00, 0x00}, "no mechanism OID"},
		"other oid":     {[]byte{0x60, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x03, 0x01, 0x00}, "not Kerberos"},
		"no token id":   {[]byte{0x60, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}, "too short"},
		"one id byte":   {[]byte{0x60, 0x0c, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01}, "too short"},
	}
	for name, r := range bad {
		if _, _, err := splitToken(r.b); err == nil || !strings.Contains(err.Error(), r.text) {
			t.Errorf("%s: %v, want %q", name, err, r.text)
		}
	}
	// an OID of exactly the body's size and a token id of exactly two bytes are fine
	if id, msg, err := splitToken([]byte{0x60, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00}); err != nil || id != tokIDAPReq || len(msg) != 0 {
		t.Errorf("a token with an empty message: %x %v", id, err)
	}
}

func TestParseCCacheNeverPanics(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty": nil, "one byte": {5}, "version only": {5, 4}, "truncated header": {5, 4, 0, 12},
		"garbage": bytes.Repeat([]byte{0xff}, 64),
	} {
		if cc, err := ParseCCache(b); err == nil {
			t.Errorf("%s: parsed as %v", name, cc)
		}
	}
}

func TestLoadCCacheRefusals(t *testing.T) {
	d := t.TempDir()
	empty := filepath.Join(d, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCCache(empty); err == nil {
		t.Error("an empty cache loaded")
	}
	if _, err := loadCCache(filepath.Join(d, "missing")); err == nil {
		t.Error("a missing cache loaded")
	}
	if _, err := loadCCache("KEYRING:persistent:1000"); err == nil {
		t.Error("a KEYRING cache was read as a file")
	}
	big := filepath.Join(d, "big")
	if err := os.WriteFile(big, make([]byte, maxCCache+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCCache(big); err == nil {
		t.Error("an oversized cache loaded")
	}
}

func TestCCachePathFollowsKRB5CCNAME(t *testing.T) {
	t.Setenv("KRB5CCNAME", "FILE:/run/user/1000/krb5cc")
	if got := ccachePath(); got != "/run/user/1000/krb5cc" {
		t.Errorf("FILE: prefix kept: %q", got)
	}
	t.Setenv("KRB5CCNAME", "/tmp/cc")
	if got := ccachePath(); got != "/tmp/cc" {
		t.Errorf("bare path: %q", got)
	}
	t.Setenv("KRB5CCNAME", "")
	if got := ccachePath(); got == "" {
		t.Error("no default path")
	}
}

func TestFromCCacheAndKeytabErrors(t *testing.T) {
	d := t.TempDir()
	conf := filepath.Join(d, "krb5.conf")
	if err := os.WriteFile(conf, []byte("[libdefaults]\n default_realm = EXAMPLE.ORG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromCCache(filepath.Join(d, "none"), conf); err == nil {
		t.Error("a missing ccache")
	}
	if _, err := FromCCache("", filepath.Join(d, "noconf")); err == nil {
		t.Error("a missing krb5.conf")
	}
	if _, err := FromKeytab(filepath.Join(d, "none"), "u", "EXAMPLE.ORG", conf); err == nil {
		t.Error("a missing keytab")
	}
	if _, err := FromKeytab(filepath.Join(d, "none"), "u", "EXAMPLE.ORG", filepath.Join(d, "noconf")); err == nil {
		t.Error("a missing krb5.conf for a keytab")
	}
	t.Setenv("KRB5_CONFIG", conf)
	if _, err := loadConfig(""); err != nil {
		t.Errorf("KRB5_CONFIG: %v", err)
	}
}

func TestInitiatorStateRefusals(t *testing.T) {
	i := &Initiator{}
	if _, err := i.InitSecContext(); err == nil {
		t.Error("no client")
	}
	if _, err := i.AcceptSecContext([]byte{1}); err == nil {
		t.Error("a token before the context started")
	}
	if i.SessionKey() != nil || i.Sum([]byte("x")) != nil || i.Complete() {
		t.Error("an unfinished context has a key, a MIC or is complete")
	}
	if err := i.VerifyMIC(nil, nil); err == nil {
		t.Error("a MIC verified without a context")
	}
	a := &Authenticator{}
	a.SPN = "cifs/x"
	in, err := a.Initiator("")
	if err != nil || in.(*Initiator).TargetSPN != "cifs/x" {
		t.Errorf("the SPN override: %v", err)
	}
	if _, err := (&Initiator{Client: nil, TargetSPN: "x"}).InitSecContext(); err == nil {
		t.Error("no client")
	}
}

func TestAcceptSecContextRefusals(t *testing.T) {
	i := &Initiator{started: true}
	if _, err := i.AcceptSecContext(gssToken(tokIDError, []byte{0})); err == nil {
		t.Error("a KRB-ERROR token with garbage")
	}
	if _, err := i.AcceptSecContext(gssToken([2]byte{0x04, 0x04}, nil)); err == nil {
		t.Error("an unknown token id")
	}
	if _, err := i.AcceptSecContext(gssToken(tokIDAPRep, []byte{1, 2})); err == nil {
		t.Error("a garbage AP-REP")
	}
	if _, err := i.AcceptSecContext([]byte("junk")); err == nil {
		t.Error("junk")
	}
	i.done = true
	if _, err := i.AcceptSecContext(gssToken(tokIDAPRep, nil)); err == nil {
		t.Error("a second token after completion")
	}
}

// Sum and VerifyMIC against an acceptor written from RFC 4121 section 4.2: the
// initiator signs with key usage 25 and the acceptor with 23, and the
// acceptor-subkey flag follows the subkey the context uses.
func TestMICRoundTrip(t *testing.T) {
	et, err := crypto.GetEtype(etypeID.AES256_CTS_HMAC_SHA1_96)
	if err != nil {
		t.Fatal(err)
	}
	key, err := types.GenerateEncryptionKey(et)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte{0x30, 0x0c, 0x06, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	for _, acc := range []bool{false, true} {
		i := &Initiator{ctxKey: key, acc: acc, done: true}
		mic := i.Sum(msg)
		if mic == nil {
			t.Fatal("no MIC")
		}
		var tok gssapi.MICToken
		if err := tok.Unmarshal(mic, false); err != nil { // false: an initiator token
			t.Fatal(err)
		}
		tok.Payload = msg
		if ok, err := tok.Verify(key, keyusage.GSSAPI_INITIATOR_SIGN); !ok || err != nil {
			t.Fatalf("acc=%v: the acceptor cannot verify the initiator's MIC: %v", acc, err)
		}
		if (tok.Flags&gssapi.MICTokenFlagAcceptorSubkey != 0) != acc {
			t.Errorf("acc=%v: flags %#x", acc, tok.Flags)
		}

		// the acceptor's MIC, checked by the initiator
		fl := byte(gssapi.MICTokenFlagSentByAcceptor)
		if acc {
			fl |= gssapi.MICTokenFlagAcceptorSubkey
		}
		am := gssapi.MICToken{Flags: fl, Payload: msg}
		if err := am.SetChecksum(key, keyusage.GSSAPI_ACCEPTOR_SIGN); err != nil {
			t.Fatal(err)
		}
		ab, err := am.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := i.VerifyMIC(msg, ab); err != nil {
			t.Errorf("acc=%v: the acceptor's MIC: %v", acc, err)
		}
		if err := i.VerifyMIC(append([]byte{0}, msg...), ab); err == nil {
			t.Errorf("acc=%v: a MIC over another list verified", acc)
		}
		ab[len(ab)-1] ^= 1
		if err := i.VerifyMIC(msg, ab); err == nil {
			t.Errorf("acc=%v: a corrupt MIC verified", acc)
		}
		if err := i.VerifyMIC(msg, ab[:5]); err == nil {
			t.Errorf("acc=%v: a truncated MIC verified", acc)
		}
	}
	// the subkey flag must agree with the context
	i := &Initiator{ctxKey: key, acc: false, done: true}
	am := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor | gssapi.MICTokenFlagAcceptorSubkey, Payload: msg}
	if err := am.SetChecksum(key, keyusage.GSSAPI_ACCEPTOR_SIGN); err != nil {
		t.Fatal(err)
	}
	ab, _ := am.Marshal()
	if err := i.VerifyMIC(msg, ab); err == nil {
		t.Error("a MIC naming the acceptor subkey verified in a context without one")
	}
	sealed := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor | gssapi.MICTokenFlagSealed, Payload: msg}
	if err := sealed.SetChecksum(key, keyusage.GSSAPI_ACCEPTOR_SIGN); err != nil {
		t.Fatal(err)
	}
	sb, _ := sealed.Marshal()
	if err := i.VerifyMIC(msg, sb); err == nil {
		t.Error("a sealed MIC verified")
	}
}

func FuzzSplitToken(f *testing.F) {
	f.Add(gssToken(tokIDAPReq, []byte("ap-req")))
	f.Add(gssToken(tokIDAPRep, nil))
	f.Add([]byte{0x60, 0x82, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		id, msg, err := splitToken(b)
		if err != nil {
			return
		}
		if again := gssToken(id, msg); len(again) > len(b)+4 {
			t.Fatalf("a %d byte token re-frames to %d bytes", len(b), len(again))
		}
	})
}

func FuzzParseCCache(f *testing.F) {
	f.Add([]byte{5, 4, 0, 12, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{5, 4})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		ParseCCache(b) // must neither panic nor hang
	})
}

func FuzzAcceptSecContext(f *testing.F) {
	f.Add(gssToken(tokIDAPRep, []byte{0x6f, 0x03, 0x30, 0x01, 0x00}))
	f.Add(gssToken(tokIDError, []byte{0x7e, 0x00}))
	f.Fuzz(func(t *testing.T, b []byte) {
		i := &Initiator{started: true}
		if _, err := i.AcceptSecContext(b); err == nil {
			t.Fatal("a token accepted by an initiator with no ticket")
		}
	})
}
