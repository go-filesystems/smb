package smb_test

import (
	"context"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-filesystems/go-smb2"
	gclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"

	fssmb "github.com/go-filesystems/smb"
	smbclient "github.com/go-filesystems/smb/client"
	"github.com/go-filesystems/smb/client/krb"
)

// The in-house client engine authenticating with Kerberos: the client side of
// [MS-SMB2] 3.2.5.3 over SPNEGO (RFC 4178) and RFC 4121, judged by the in-repo
// server's Acceptor (kerberos_test.go), which checks the AP-REQ and returns the
// key the session is signed and encrypted with.

const krbHost = "fs.example.org"

func (r *krbRig) target() smbclient.Target {
	_, port, _ := net.SplitHostPort(r.addr)
	return smbclient.Target{Host: krbHost, Port: port, Share: "disk"}
}

// ticketHolder is a gokrb5 client holding a service ticket for spn made under kt.
func (r *krbRig) ticketHolder(t *testing.T, who, spn string, kt interface{}) *krb.Authenticator {
	t.Helper()
	start, end := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	tkt, key := mint(t, r.kt, who, spn, start, end)
	return krb.New(krbClient(t, who, tkt, key, start, end))
}

func (r *krbRig) dialClient(ctx context.Context, a smbclient.Authenticator, o smbclient.Options) (*smbclient.Session, error) {
	o.Auth = a
	o.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, r.addr)
	}
	return smbclient.Dial(ctx, r.target(), o)
}

func ctx10(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestClientKerberosSignedAndEncrypted(t *testing.T) {
	for _, enc := range []bool{false, true} {
		name := "signed"
		if enc {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(s *fssmb.Server) { s.EncryptData = enc })
			ses, err := r.dialClient(ctx10(t), r.ticketHolder(t, "alice", krbSPN, nil), smbclient.Options{AllowUnencrypted: !enc})
			if err != nil {
				t.Fatalf("the in-house client was refused: %v", err)
			}
			defer ses.Close()
			if ses.Encrypted() != enc {
				t.Fatalf("Encrypted() = %v, want %v", ses.Encrypted(), enc)
			}
			sh, err := ses.Mount("disk")
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close()
			if _, err := sh.Statfs(""); err != nil {
				t.Fatalf("statfs: %v", err)
			}
		})
	}
}

// A Kerberos key of 32 bytes (AES256 tickets, so an AES256 acceptor subkey) with
// an AES-256 cipher: the whole key is the KDF input, and a file written and read
// back proves the server derived the same keys ([MS-SMB2] 3.2.5.3.1).
func TestClientKerberosAES256KeyAndCipher(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  func(fssmb.ClientOptions) fssmb.ClientOptions
	}{{"aes256-cipher", fssmb.OfferAES256}, {"aes128-cipher", fssmb.OfferAES128}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, func(s *fssmb.Server) { s.EncryptData = true })
			a := r.ticketHolder(t, "alice", krbSPN, nil)
			init, err := a.Initiator(krbHost)
			if err != nil {
				t.Fatal(err)
			}
			nc, err := net.Dial("tcp", r.addr)
			if err != nil {
				t.Fatal(err)
			}
			c, err := fssmb.ClientDial(ctx10(t), nc, tc.opt(fssmb.ClientOptions{GSS: init, Host: krbHost}))
			if err != nil {
				nc.Close()
				t.Fatalf("dial: %v", err)
			}
			defer c.Logoff(ctx10(t))
			if !c.Encrypted() {
				t.Fatal("the session is not encrypted")
			}
			if k := init.SessionKey(); len(k) != 32 {
				t.Fatalf("the Kerberos key is %d bytes, want 32 (AES256)", len(k))
			}
			sh, err := c.Mount(ctx10(t), "disk")
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close(ctx10(t))
			want := strings.Repeat("kerberos-", 5000)
			if err := sh.WriteFile(ctx10(t), "k.txt", []byte(want)); err != nil {
				t.Fatalf("write: %v", err)
			}
			f, err := sh.Open(ctx10(t), "k.txt")
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(f)
			f.Close()
			if err != nil || string(got) != want {
				t.Fatalf("read back %d bytes, %v", len(got), err)
			}
		})
	}
}

// A user the share refuses is still authenticated by Kerberos: the failure is at
// the tree, not at the authentication.
func TestClientKerberosShareAccess(t *testing.T) {
	r := newRig(t, nil)
	ses, err := r.dialClient(ctx10(t), r.ticketHolder(t, "bob", krbSPN, nil), smbclient.Options{AllowUnencrypted: true})
	if err != nil {
		t.Fatalf("bob authenticates: %v", err)
	}
	defer ses.Close()
	_, err = ses.Mount("disk")
	var se *smbclient.StepError
	if !errors.As(err, &se) || se.Step != smbclient.StepTree {
		t.Fatalf("the share let bob in or failed elsewhere: %v", err)
	}
}

func TestClientKerberosRefusals(t *testing.T) {
	r := newRig(t, nil)
	opt := smbclient.Options{AllowUnencrypted: true}
	wantAuth := func(t *testing.T, err error) {
		t.Helper()
		var se *smbclient.StepError
		if !errors.As(err, &se) || se.Step != smbclient.StepAuth {
			t.Fatalf("want an auth-step failure, got %v", err)
		}
	}

	t.Run("unknown principal", func(t *testing.T) {
		_, err := r.dialClient(ctx10(t), r.ticketHolder(t, "mallory", krbSPN, nil), opt)
		wantAuth(t, err)
	})

	t.Run("wrong service", func(t *testing.T) {
		other := keytabFor(t, "cifs/other.example.org", "another-secret")
		start, end := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
		tkt, key := mint(t, other, "alice", "cifs/other.example.org", start, end)
		a := krb.New(krbClient(t, "alice", tkt, key, start, end))
		a.SPN = "cifs/other.example.org"
		_, err := r.dialClient(ctx10(t), a, opt)
		wantAuth(t, err)
		if why := r.acc.lastRefusal(); !strings.Contains(why, "rejected") {
			t.Errorf("the acceptor did not refuse it itself: %q", why)
		}
	})

	t.Run("no ticket for the service", func(t *testing.T) {
		a := r.ticketHolder(t, "alice", krbSPN, nil)
		a.SPN = "cifs/unknown.example.org" // no KDC to ask
		_, err := r.dialClient(ctx10(t), a, opt)
		wantAuth(t, err)
		var ge *fssmb.GSSError
		if !errors.As(err, &ge) {
			t.Errorf("not a GSSError: %v", err)
		}
	})

	t.Run("an address has no service name", func(t *testing.T) {
		a := r.ticketHolder(t, "alice", krbSPN, nil)
		if _, err := a.Initiator("192.0.2.1"); err == nil {
			t.Error("an IP address made a service principal")
		}
		if _, err := a.Initiator(""); err == nil {
			t.Error("an empty host made a service principal")
		}
	})

	t.Run("replay", func(t *testing.T) {
		first := &spy{Initiator: mustInit(t, r.ticketHolder(t, "alice", krbSPN, nil))}
		if s, err := dialGSS(t, r, first); err != nil {
			t.Fatal(err)
		} else {
			s.Logoff(ctx10(t))
		}
		again := &spy{Initiator: mustInit(t, r.ticketHolder(t, "alice", krbSPN, nil)), replay: first.sent}
		if s, err := dialGSS(t, r, again); err == nil {
			s.Logoff(ctx10(t))
			t.Fatal("a replayed AP-REQ was accepted")
		}
		if why := r.acc.lastRefusal(); !strings.Contains(why, "replay") {
			t.Errorf("the acceptor did not refuse it as a replay: %q", why)
		}
	})

	t.Run("expired ticket", func(t *testing.T) {
		now := time.Now()
		start, end := now.Add(-time.Hour), now.Add(-10*time.Minute)
		tkt, key := mint(t, r.kt, "alice", krbSPN, start, end)
		cl := krbClient(t, "alice", tkt, key, start, end)
		in := &forced{cl: cl, tkt: &tkt, key: &key}
		if s, err := dialGSS(t, r, in); err == nil {
			s.Logoff(ctx10(t))
			t.Fatal("an expired ticket was accepted")
		}
		if why := r.acc.lastRefusal(); !strings.Contains(why, "expired") {
			t.Errorf("the acceptor did not refuse it as expired: %q", why)
		}
	})
}

func mustInit(t *testing.T, a *krb.Authenticator) *krb.Initiator {
	t.Helper()
	i, err := a.Initiator(krbHost)
	if err != nil {
		t.Fatal(err)
	}
	return i.(*krb.Initiator)
}

func dialGSS(t *testing.T, r *krbRig, g fssmb.GSSInitiator) (*fssmb.ClientConn, error) {
	t.Helper()
	nc, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	c, err := fssmb.ClientDial(ctx10(t), nc, fssmb.ClientOptions{GSS: g, Host: krbHost, AllowUnencrypted: true})
	if err != nil {
		nc.Close()
	}
	return c, err
}

// spy records, or replaces, the first token.
type spy struct {
	*krb.Initiator
	replay []byte
	sent   []byte
}

func (s *spy) InitSecContext() ([]byte, error) {
	tok, err := s.Initiator.InitSecContext()
	if err != nil {
		return nil, err
	}
	if s.replay != nil {
		tok = s.replay
	}
	s.sent = tok
	return tok, nil
}

// forced builds the AP-REQ from a ticket the client library would refuse to use.
type forced struct {
	cl  *gclient.Client
	tkt *messages.Ticket
	key *types.EncryptionKey
}

func (f *forced) OID() asn1.ObjectIdentifier { return asn1.ObjectIdentifier(oidKerberos) }
func (f *forced) InitSecContext() ([]byte, error) {
	t, err := spnego.NewKRB5TokenAPREQ(f.cl, *f.tkt, *f.key, []int{gssapi.ContextFlagMutual}, []int{flags.APOptionMutualRequired})
	if err != nil {
		return nil, err
	}
	return t.Marshal()
}
func (f *forced) AcceptSecContext([]byte) ([]byte, error) { return nil, errors.New("not reached") }
func (f *forced) Sum([]byte) []byte                       { return nil }
func (f *forced) SessionKey() []byte                      { return nil }

// A failing initiator is a GSSError, reported as an authentication failure.
type brokenInit struct{ smb2.NTLMInitiator }

func (b *brokenInit) InitSecContext() ([]byte, error) { return nil, errors.New("no credentials") }

func TestClientGSSInitiatorFailure(t *testing.T) {
	r := newRig(t, nil)
	_, err := dialGSS(t, r, &brokenInit{})
	var ge *fssmb.GSSError
	if !errors.As(err, &ge) {
		t.Fatalf("want a GSSError, got %v", err)
	}
}

// Any GSS initiator is driven, not only Kerberos: go-smb2's NTLM initiator
// through the generic SPNEGO path, against the server's NTLM.
func TestClientGenericInitiatorNTLM(t *testing.T) {
	r := newRig(t, nil)
	r.srv.AddUser("alice", "hunter2")
	in := &smb2.NTLMInitiator{User: "alice", Password: "hunter2", TargetSPN: "cifs/" + krbHost}
	c, err := dialGSS(t, r, in)
	if err != nil {
		t.Fatalf("NTLM through the generic driver: %v", err)
	}
	defer c.Logoff(ctx10(t))
	sh, err := c.Mount(ctx10(t), "disk")
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close(ctx10(t))
	if err := sh.WriteFile(ctx10(t), "n.txt", []byte("ntlm")); err != nil {
		t.Fatal(err)
	}

	bad := &smb2.NTLMInitiator{User: "alice", Password: "wrong", TargetSPN: "cifs/" + krbHost}
	if c, err := dialGSS(t, r, bad); err == nil {
		c.Logoff(ctx10(t))
		t.Fatal("a wrong password was accepted")
	}
}

// The generic driver sends a mechListMIC over the list it offered.
func TestClientBadMechListMIC(t *testing.T) {
	r := newRig(t, nil)
	r.srv.AddUser("alice", "hunter2")
	in := &badMIC{NTLMInitiator: smb2.NTLMInitiator{User: "alice", Password: "hunter2", TargetSPN: "cifs/" + krbHost}}
	c, err := dialGSS(t, r, in)
	if err != nil {
		t.Fatal(err)
	}
	c.Logoff(ctx10(t))
	// RFC 4178 section 5: the MIC covers the DER MechTypeList this client offered,
	// here SEQUENCE { NTLMSSP }.
	want := []byte{0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	if string(in.list) != string(want) {
		t.Fatalf("the mechListMIC covered %x, want %x", in.list, want)
	}
}

type badMIC struct {
	smb2.NTLMInitiator
	list []byte
}

func (b *badMIC) Sum(m []byte) []byte {
	b.list = append([]byte(nil), m...)
	return b.NTLMInitiator.Sum(m)
}
