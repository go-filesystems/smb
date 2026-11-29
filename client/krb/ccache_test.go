package krb

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-filesystems/smb/client"
	gclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const testRealm = "EXAMPLE.ORG"

type enc []byte

func (e *enc) u16(n int)     { *e = binary.BigEndian.AppendUint16(*e, uint16(n)) }
func (e *enc) u32(n int)     { *e = binary.BigEndian.AppendUint32(*e, uint32(n)) }
func (e *enc) data(b []byte) { e.u32(len(b)); *e = append(*e, b...) }
func (e *enc) princ(name ...string) {
	e.u32(1) // KRB5_NT_PRINCIPAL
	e.u32(len(name))
	e.data([]byte(testRealm))
	for _, n := range name {
		e.data([]byte(n))
	}
}

// ccacheBytes is a version 4 credential cache holding a TGT for user (and
// nothing else when withTGT is false), written from the file format of the MIT
// documentation ("Credential cache file format").
func ccacheBytes(t *testing.T, user string, withTGT bool) []byte {
	t.Helper()
	var e enc
	e = append(e, 5, 4)
	e.u16(0) // header length: no tags
	e.princ(user)
	if !withTGT {
		return e
	}
	kt := keytab.New()
	if err := kt.AddEntry("krbtgt/"+testRealm, testRealm, "tgs-secret", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tkt, key, err := messages.NewTicket(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, user), testRealm,
		types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+testRealm), testRealm,
		types.NewKrbFlags(), kt, 18, 1, now, now, now.Add(time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tb, err := tkt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	e.princ(user)
	e.princ("krbtgt", testRealm)
	e.u16(int(key.KeyType))
	e.data(key.KeyValue)
	for i := 0; i < 4; i++ {
		e.u32(int(now.Unix()) + i*3600)
	}
	e = append(e, 0)          // is_skey
	e = append(e, 0, 0, 0, 0) // ticket flags
	e.u32(0)                  // addresses
	e.u32(0)                  // authdata
	e.data(tb)
	e.data(nil) // second ticket
	return e
}

func writeFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodConf = "[libdefaults]\n default_realm = EXAMPLE.ORG\n"

func TestParseCCachePositive(t *testing.T) {
	cc, err := ParseCCache(ccacheBytes(t, "alice", true))
	if err != nil {
		t.Fatal(err)
	}
	if cc.DefaultPrincipal.Realm != testRealm || len(cc.Credentials) != 1 {
		t.Fatalf("realm %q, %d credentials", cc.DefaultPrincipal.Realm, len(cc.Credentials))
	}
	if _, err := ParseCCache(nil); err == nil || !strings.Contains(err.Error(), "empty or truncated") {
		t.Errorf("an empty cache: %v", err)
	}
	if _, err := ParseCCache([]byte{5, 9}); err == nil || strings.Contains(err.Error(), "malformed") {
		t.Errorf("a wrong version must be an error, not a recovered panic: %v", err)
	}
	if _, err := ParseCCache([]byte{5, 4}); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("a cache cut after its version must be a recovered panic: %v", err)
	}
}

func TestFromCCache(t *testing.T) {
	d := t.TempDir()
	conf := writeFile(t, d, "krb5.conf", []byte(goodConf))
	cc := writeFile(t, d, "cc", ccacheBytes(t, "alice", true))
	a, err := FromCCache(cc, conf)
	if err != nil {
		t.Fatal(err)
	}
	in, err := a.Initiator("fs.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if got := in.(*Initiator).TargetSPN; got != "cifs/fs.example.org" {
		t.Errorf("SPN %q", got)
	}
	var _ client.Authenticator = a

	// the default path comes from KRB5CCNAME, the config from KRB5_CONFIG
	t.Setenv("KRB5CCNAME", "FILE:"+cc)
	t.Setenv("KRB5_CONFIG", conf)
	if _, err := FromCCache("", ""); err != nil {
		t.Errorf("from the environment: %v", err)
	}

	// each refusal is its own: a good cache with a bad config, and the reverse
	if _, err := FromCCache(cc, filepath.Join(d, "missing.conf")); err == nil || !strings.Contains(err.Error(), "could not be opened") {
		t.Errorf("a missing krb5.conf: %v", err)
	}
	notgt := writeFile(t, d, "notgt", ccacheBytes(t, "alice", false))
	if _, err := FromCCache(notgt, conf); err == nil || !strings.Contains(err.Error(), "TGT not found") {
		t.Errorf("a cache without a TGT: %v", err)
	}
	if _, err := FromCCache(filepath.Join(d, "missing"), conf); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing cache: %v", err)
	}
}

func TestFromKeytab(t *testing.T) {
	d := t.TempDir()
	conf := writeFile(t, d, "krb5.conf", []byte(goodConf))
	kt := keytab.New()
	if err := kt.AddEntry("alice", testRealm, "pw", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ktp := writeFile(t, d, "kt", b)
	a, err := FromKeytab(ktp, "alice", testRealm, conf)
	if err != nil || a == nil {
		t.Fatalf("FromKeytab: %v", err)
	}
	if _, err := FromKeytab(ktp, "alice", testRealm, filepath.Join(d, "missing.conf")); err == nil || !strings.Contains(err.Error(), "could not be opened") {
		t.Errorf("a missing krb5.conf: %v", err)
	}
	if _, err := FromKeytab(writeFile(t, d, "bad", []byte("not a keytab")), "alice", testRealm, conf); err == nil || !strings.Contains(err.Error(), "keytab") {
		t.Errorf("a bad keytab: %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	d := t.TempDir()
	if cfg, err := loadConfig(filepath.Join(d, "missing")); err == nil || cfg != nil {
		t.Errorf("a missing config: %v, %v", cfg, err)
	}
	p := writeFile(t, d, "ok", []byte(goodConf))
	cfg, err := loadConfig(p)
	if err != nil || cfg == nil {
		t.Fatalf("%v", err)
	}
	var _ *config.Config = cfg
	t.Setenv("KRB5_CONFIG", "")
	if _, err := loadConfig(""); err == nil && !fileExists("/etc/krb5.conf") {
		t.Error("no path and no /etc/krb5.conf, yet it loaded")
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestLoadCCacheErrors(t *testing.T) {
	d := t.TempDir()
	if _, err := loadCCache(filepath.Join(d, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	// the text is the OS's: Windows says "Incorrect function" for a read of a directory
	if _, err := loadCCache(d); err == nil || (runtime.GOOS != "windows" && !strings.Contains(err.Error(), "is a directory")) {
		t.Errorf("a directory: %v", err)
	}
	big := writeFile(t, d, "big", make([]byte, maxCCache+1))
	if _, err := loadCCache(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized cache: %v", err)
	}
	exact := writeFile(t, d, "exact", make([]byte, maxCCache))
	if _, err := loadCCache(exact); err == nil || strings.Contains(err.Error(), "larger than") {
		t.Errorf("a cache of exactly the bound is read, then refused as malformed: %v", err)
	}
	if runtime.GOOS == "windows" {
		return // a colon is not a legal file name character there; the drive letter case is every other test
	}
	// a name with a colon that is not an absolute path is another cache type,
	// even when a file of that name exists
	t.Chdir(d)
	writeFile(t, d, "KEYRING:x", ccacheBytes(t, "alice", true))
	if _, err := loadCCache("KEYRING:x"); err == nil || !strings.Contains(err.Error(), "only FILE caches") {
		t.Errorf("a KEYRING cache: %v", err)
	}
	// an absolute path with a colon in a directory name is a file
	cd := filepath.Join(d, "a:b")
	if err := os.Mkdir(cd, 0o700); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, cd, "cc", ccacheBytes(t, "alice", true))
	if _, err := loadCCache(p); err != nil {
		t.Errorf("an absolute path with a colon: %v", err)
	}
}

func TestInitiatorHostRefusals(t *testing.T) {
	a := &Authenticator{}
	if _, err := a.Initiator(""); err == nil || !strings.Contains(err.Error(), "no server name") {
		t.Errorf("an empty host: %v", err)
	}
	for _, h := range []string{"192.0.2.1", "::1", "[::1]"} {
		if _, err := a.Initiator(h); err == nil || !strings.Contains(err.Error(), "is an address") {
			t.Errorf("%s: %v", h, err)
		}
	}
	if _, err := a.Initiator("fs"); err != nil {
		t.Errorf("a short name: %v", err)
	}
}

// the state refusals of a context that has a client
func TestInitSecContextRefusals(t *testing.T) {
	d := t.TempDir()
	conf, err := config.NewFromString(goodConf)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ParseCCache(ccacheBytes(t, "alice", true))
	if err != nil {
		t.Fatal(err)
	}
	cl, err := gclient.NewFromCCache(cc, conf)
	if err != nil {
		t.Fatal(err)
	}
	_ = d
	if _, err := (&Initiator{Client: cl}).InitSecContext(); err == nil || !strings.Contains(err.Error(), "no target service principal") {
		t.Errorf("no SPN: %v", err)
	}
	// there is no KDC: asking for a ticket fails, and says which one
	i := &Initiator{Client: cl, TargetSPN: "cifs/fs.example.org"}
	if _, err := i.InitSecContext(); err == nil || !strings.Contains(err.Error(), "service ticket for cifs/fs.example.org") {
		t.Errorf("no ticket: %v", err)
	}
	if _, err := i.InitSecContext(); err == nil || !strings.Contains(err.Error(), "already started") {
		t.Errorf("a second start: %v", err)
	}
}
