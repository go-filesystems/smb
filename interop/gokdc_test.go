package interop

import (
	"net"
	"testing"
	"time"

	"github.com/go-authn/directory"
	"github.com/go-authn/kdc"
	"github.com/go-authn/krb5"
	"github.com/jcmturner/gokrb5/v8/keytab"

	"github.com/go-filesystems/smb/client/krb"
)

type onlyOne struct{ id *directory.Identity }

func (o onlyOne) Identities() ([]*directory.Identity, error) {
	return []*directory.Identity{o.id}, nil
}
func (o onlyOne) Describe() string                 { return "one person" }
func (o onlyOne) Members(string) ([]string, error) { return nil, nil }

// go-authn/kdc issues the ticket, Samba (standalone, keytab only) accepts it:
// the KDC and the file server share nothing but the key of cifs/<host>, and the
// in-house client engine goes through the AS and TGS exchanges of the KDC by
// password, then the AP exchange of SMB.
func TestSambaWithGoAuthnKDC(t *testing.T) {
	// aes256-cts-hmac-sha1-96 (18): the key is 32 bytes, so the session key the
	// SMB encryption derives from is the whole 32 bytes.
	all, only := keytab.New(), keytab.New()
	for _, p := range []string{"krbtgt/" + realm, "cifs/" + host} {
		if err := all.AddEntry(p, realm, "throwaway key of "+p, time.Now(), 1, 18); err != nil {
			t.Fatal(err)
		}
	}
	if err := only.AddEntry("cifs/"+host, realm, "throwaway key of cifs/"+host, time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	srv, err := kdc.New(kdc.Config{
		Realm:                  realm,
		People:                 onlyOne{directory.NewIdentity(user, directory.WithPassword(pass))},
		Services:               all,
		AllowPasswordDerivedAS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTCP(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	kt, err := only.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b := newBox(t)
	ctx := ctxMin(t)
	b.serve(ctx, kt)

	cl, err := krb5.NewClient(krb5.ClientConfig{Realm: realm, KDCs: []string{ln.Addr().String()}, TCPOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	tgt, err := cl.TGTWithPassword(ctx, user+"@"+realm, pass)
	if err != nil {
		t.Fatalf("AS exchange with go-authn/kdc: %v", err)
	}
	a := krb.New(cl, tgt)

	for _, enc := range []bool{false, true} {
		name, mode := "signed", "off"
		if enc {
			name, mode = "encrypted", "required"
		}
		b.setEncrypt(ctx, mode)
		t.Run(name, func(t *testing.T) {
			ses, err := dial(ctx, b, a, !enc)
			if err != nil {
				t.Fatalf("Samba refused a go-authn/kdc ticket from the in-house client: %v\nsmbd log:\n%s", err, b.run(ctx, nil, "cat", "/var/log/samba/log.smbd"))
			}
			defer ses.Close()
			if ses.Encrypted() != enc {
				t.Fatalf("Encrypted() = %v, want %v", ses.Encrypted(), enc)
			}
			listsHello(t, ses)
		})
	}
}
