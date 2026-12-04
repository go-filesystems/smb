package interop

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/go-authn/krb5"

	"github.com/go-filesystems/smb/client/krb"
)

// A Samba Active Directory domain controller is a third KDC (Samba's own, the
// Heimdal one) and the file server that trusts it: the ticket is made by the
// DC and read by the DC's own smbd. Each case pins the key types the accounts
// support (msDS-SupportedEncryptionTypes: 8 = AES128, 16 = AES256) so the
// session key is of that type and no other.
func TestSambaADDC(t *testing.T) {
	for _, c := range []struct {
		name  string
		types int
	}{{"aes128", 8}, {"aes256", 16}} {
		t.Run(c.name, func(t *testing.T) { sambaADDC(t, c.types) })
	}
}

func sambaADDC(t *testing.T, types int) {
	// Provisioning a DC chowns the sysvol to ids of the domain's id range
	// (3000000 and up): a rootless engine maps 65536 ids only, and Samba 4.22
	// panics in set_nt_acl ("Security context active token stack underflow",
	// measured with rootless podman 4.9.3 on fractal). It needs a rootful
	// engine, so it is opt-in. It has NOT been run to completion yet.
	if os.Getenv("SMB_INTEROP_ADDC") != "1" {
		t.Skip("set SMB_INTEROP_ADDC=1 (rootful engine) to provision a Samba AD DC")
	}
	b := newBox(t)
	ctx := ctxMin(t)
	b.write(ctx, "/etc/krb5.conf", "644", []byte(serverKrb5Conf))
	b.must(ctx, nil, "rm", "-f", "/etc/samba/smb.conf")
	b.must(ctx, nil, "samba-tool", "domain", "provision", "--realm="+realm, "--domain=EXAMPLE",
		"--server-role=dc", "--dns-backend=SAMBA_INTERNAL", "--use-rfc2307",
		"--adminpass="+pass+"Adm1n")
	b.must(ctx, nil, "samba-tool", "user", "create", user, pass)
	// the DC account and the user take only the key type under test
	ldif := fmt.Sprintf("dn: CN=%s,CN=Users,DC=example,DC=test\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: %d\n\n"+
		"dn: CN=SMB,OU=Domain Controllers,DC=example,DC=test\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: %d\n",
		user, types, types)
	b.must(ctx, []byte(ldif), "ldbmodify", "-H", "/var/lib/samba/private/sam.ldb", "/dev/stdin")
	b.spawn(ctx, "samba", "-i", "-M", "single")
	for i := 0; ; i++ {
		if b.run(ctx, nil, "smbclient", "-L", "127.0.0.1", "-U", user+"%"+pass).code == 0 {
			break
		}
		if i == 150 {
			t.Fatalf("the DC did not come up:\n%s", b.run(ctx, nil, "sh", "-c", "tail -n 40 /var/log/samba/log.samba"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("tested: %s", b.versions(ctx))

	cl, err := krb5.NewClient(krb5.ClientConfig{Realm: realm, KDCs: []string{b.KDC}, TCPOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	tgt, err := cl.TGTWithPassword(ctx, user+"@"+realm, pass)
	if err != nil {
		t.Fatalf("AS exchange with the Samba DC: %v", err)
	}
	a := krb.New(cl, tgt)
	ses, err := dialShare(ctx, b, a, true, "netlogon")
	if err != nil {
		t.Fatalf("the Samba DC refused the in-house client: %v", err)
	}
	defer ses.Close()
	sh, err := ses.Mount("netlogon")
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	if _, err := sh.ReadDir(""); err != nil {
		t.Fatal(err)
	}
	if fi, err := sh.Statfs(""); err != nil || fi.Total == 0 {
		t.Fatalf("Statfs: %+v %v", fi, err)
	}
}
