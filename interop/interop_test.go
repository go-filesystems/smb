package interop

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	smbclient "github.com/go-filesystems/smb/client"
	"github.com/go-filesystems/smb/client/krb"
)

// dial opens a session on the published port of the box, naming the server
// smb.example.test so the SPN is cifs/smb.example.test.
func dial(ctx context.Context, b *box, a smbclient.Authenticator, allowUnenc bool) (*smbclient.Session, error) {
	return dialShare(ctx, b, a, allowUnenc, share)
}

func dialShare(ctx context.Context, b *box, a smbclient.Authenticator, allowUnenc bool, sh string) (*smbclient.Session, error) {
	_, port, _ := net.SplitHostPort(b.SMB)
	return smbclient.Dial(ctx, smbclient.Target{Host: host, Port: port, Share: sh}, smbclient.Options{
		Auth:             a,
		AllowUnencrypted: allowUnenc,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, b.SMB)
		},
	})
}

func listsHello(t *testing.T, ses *smbclient.Session) {
	t.Helper()
	sh, err := ses.Mount(share)
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	es, err := sh.ReadDir("")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.Name == "hello.txt" {
			return
		}
	}
	t.Fatalf("hello.txt is not in %v", es)
}

// hostFile writes data under a durable-for-the-test directory and returns its path.
func hostFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSambaKerberos runs the MIT KDC case once per AES key type.
func TestSambaKerberos(t *testing.T) {
	for _, et := range []string{"aes128-cts-hmac-sha1-96", "aes256-cts-hmac-sha1-96"} {
		t.Run(et, func(t *testing.T) { sambaKerberos(t, et) })
	}
}

func sambaKerberos(t *testing.T, etype string) {
	b := newBox(t)
	b.etype = etype
	ctx := ctxMin(t)
	b.serve(ctx, nil)
	t.Logf("tested: %s", b.versions(ctx))
	conf := clientKrb5Conf(t, b.KDC)

	b.must(ctx, []byte(pass+"\n"), "kinit", user+"@"+realm)
	ccache := hostFile(t, "ccache", b.copyOut(ctx, "/tmp/krb5cc_0"))
	b.must(ctx, nil, "kadmin.local", "-q", "ktadd -norandkey -k /root/alice.keytab "+user)
	ktab := hostFile(t, "alice.keytab", b.copyOut(ctx, "/root/alice.keytab"))

	t.Run("ccache", func(t *testing.T) {
		a, err := krb.FromCCache(ccache, conf)
		if err != nil {
			t.Fatal(err)
		}
		ses, err := dial(ctx, b, a, true)
		if err != nil {
			t.Fatalf("Samba refused the in-house client: %v\nsmbd log:\n%s", err, b.run(ctx, nil, "cat", "/var/log/samba/log.smbd"))
		}
		defer ses.Close()
		listsHello(t, ses)
	})

	t.Run("keytab", func(t *testing.T) {
		a, err := krb.FromKeytab(ktab, user, realm, conf)
		if err != nil {
			t.Fatal(err)
		}
		ses, err := dial(ctx, b, a, true)
		if err != nil {
			t.Fatalf("Samba refused the in-house client: %v", err)
		}
		defer ses.Close()
		listsHello(t, ses)
	})

	t.Run("encrypted", func(t *testing.T) {
		b.setEncrypt(ctx, "required")
		defer b.setEncrypt(ctx, "desired")
		a, err := krb.FromKeytab(ktab, user, realm, conf)
		if err != nil {
			t.Fatal(err)
		}
		ses, err := dial(ctx, b, a, false)
		if err != nil {
			t.Fatalf("encrypted session: %v", err)
		}
		defer ses.Close()
		if !ses.Encrypted() {
			t.Fatal("the session is not encrypted though Samba requires it")
		}
		listsHello(t, ses)
	})

	t.Run("wrong-server-key", func(t *testing.T) {
		// Samba holds another key for cifs/host than the KDC: it cannot read the
		// ticket, and must refuse, not accept.
		b.must(ctx, nil, "kadmin.local", "-q", "cpw -randkey cifs/"+host)
		a, err := krb.FromKeytab(ktab, user, realm, conf)
		if err != nil {
			t.Fatal(err)
		}
		ses, err := dial(ctx, b, a, true)
		if err == nil {
			ses.Close()
			t.Fatal("Samba accepted a ticket made under a key it does not hold")
		}
		if strings.TrimSpace(err.Error()) == "" {
			t.Fatal("empty error")
		}
		t.Logf("refused as it must: %v", err)
	})
}
