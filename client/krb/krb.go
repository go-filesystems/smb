// Package krb is the Kerberos Authenticator of the SMB client: a GSS-API
// initiator ([RFC 4121]) that the in-house engine drives through SPNEGO
// ([RFC 4178]). It lives in a package of its own so that the SMB core and the
// client package carry no Kerberos library: only a program that imports this
// one links go-authn/krb5.
//
// The AP-REQ, the check of the AP-REP against the authenticator that was sent,
// the context key (the acceptor's subkey when the AP-REP carries one, else the
// initiator's: RFC 4121 section 2, [MS-KILE] 3.1.1.2) and the MIC tokens are
// go-authn/krb5's Initiate, Finish, MIC and VerifyMIC; this package only finds
// the credentials (a credential cache, a keytab or a client the caller has set
// up), asks the KDC for the cifs/<host> ticket when the cache holds none, and
// adapts the result to the engine's initiator interface.
//
// krb5.conf is read for the default realm and for explicit kdc lines;
// dns_lookup_kdc is not followed, so a realm needs a kdc line.
package krb

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-authn/krb5"
	"github.com/go-filesystems/smb/client"
)

// kdcTimeout bounds the KDC exchanges of one InitSecContext.
const kdcTimeout = 30 * time.Second

// Authenticator is a client.Authenticator that logs in with Kerberos.
type Authenticator struct {
	// SPN overrides the service principal, "cifs/<host>" by default.
	SPN string

	// Client runs the TGS exchange (and the AS exchange of a keytab login). Nil:
	// it is built from the krb5.conf the Authenticator was made with, when the
	// first context needs it.
	Client *krb5.Client
	// TGT is the ticket-granting ticket. Nil: it is looked up in Tickets, or
	// obtained with the keytab, when the first context needs it.
	TGT *krb5.Credential
	// Tickets are credentials looked up before the TGS exchange: a cached
	// cifs/<host> ticket saves the round trip.
	Tickets *krb5.CCache

	conf  *krbConf
	realm string
	kt    *krb5.KeytabFile
	user  string
	mu    sync.Mutex // guards Client, TGT
}

// New is an Authenticator over a krb5 client the caller has set up and a TGT
// the caller obtained with it (TGTWithPassword, TGTWithKeytab).
func New(cl *krb5.Client, tgt *krb5.Credential) *Authenticator {
	return &Authenticator{Client: cl, TGT: tgt}
}

// FromCCache uses the credentials in a credential cache. An empty path reads
// KRB5CCNAME (FILE: or a bare path; the other cache types are refused) and then
// /tmp/krb5cc_<uid>. krb5conf names the krb5.conf (empty: KRB5_CONFIG, then
// /etc/krb5.conf).
func FromCCache(path, krb5conf string) (*Authenticator, error) {
	cfg, err := loadConfig(krb5conf)
	if err != nil {
		return nil, err
	}
	if path == "" {
		path = ccachePath()
	}
	cc, err := loadCCache(path)
	if err != nil {
		return nil, err
	}
	if cc.Default.Realm == "" {
		return nil, fmt.Errorf("krb: ccache %s names no principal", path)
	}
	return &Authenticator{conf: cfg, realm: cc.Default.Realm, Tickets: cc}, nil
}

// FromKeytab logs user@realm in with the keys of a keytab.
func FromKeytab(keytabPath, user, realm, krb5conf string) (*Authenticator, error) {
	cfg, err := loadConfig(krb5conf)
	if err != nil {
		return nil, err
	}
	kt, err := krb5.LoadKeytab(keytabPath)
	if err != nil {
		return nil, fmt.Errorf("krb: keytab %s: %w", keytabPath, err)
	}
	if realm == "" {
		realm = cfg.defaultRealm
	}
	return &Authenticator{conf: cfg, realm: realm, kt: kt, user: user}, nil
}

func ccachePath() string {
	if n := os.Getenv("KRB5CCNAME"); n != "" {
		if rest, ok := strings.CutPrefix(n, "FILE:"); ok {
			return rest
		}
		return n
	}
	return fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid())
}

// loadCCache reads a credential cache (krb5.LoadCCache bounds its size and
// never panics). Only FILE caches are supported.
func loadCCache(path string) (*krb5.CCache, error) {
	if strings.Contains(path, ":") && !filepath.IsAbs(path) {
		return nil, fmt.Errorf("krb: credential cache %q: only FILE caches are supported", path)
	}
	cc, err := krb5.LoadCCache(path)
	if err != nil {
		return nil, fmt.Errorf("krb: credential cache %s: %w", path, err)
	}
	return cc, nil
}

// client returns the krb5 client, building it from krb5.conf on first use.
// The caller holds a.mu.
func (a *Authenticator) client() (*krb5.Client, error) {
	if a.Client != nil {
		return a.Client, nil
	}
	if a.conf == nil || a.realm == "" {
		return nil, errors.New("krb: no Kerberos client")
	}
	kdcs := a.conf.kdcs[a.realm]
	if len(kdcs) == 0 {
		return nil, fmt.Errorf("krb: krb5.conf has no kdc line for realm %s (dns_lookup_kdc is not followed)", a.realm)
	}
	cl, err := krb5.NewClient(krb5.ClientConfig{Realm: a.realm, KDCs: kdcs, TCPOnly: a.conf.tcpOnly})
	if err != nil {
		return nil, fmt.Errorf("krb: %w", err)
	}
	a.Client = cl
	return cl, nil
}

// serviceTicket returns the cached ticket for spn, or runs the TGS exchange.
func (a *Authenticator) serviceTicket(ctx context.Context, spn string) (*krb5.Client, *krb5.Credential, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cl, err := a.client()
	if err != nil {
		return nil, nil, err
	}
	realm := a.realm
	if realm == "" && a.Tickets != nil {
		realm = a.Tickets.Default.Realm
	}
	if a.TGT != nil {
		realm = a.TGT.Server.Realm
	}
	full := spn
	if !strings.Contains(spn, "@") && realm != "" {
		full = spn + "@" + realm
	}
	if a.Tickets != nil {
		if c, err := a.Tickets.Lookup(full, time.Now()); err == nil {
			return cl, c, nil
		}
	}
	// A keytab can log in again, so its TGT is renewed a minute before it
	// ends (gokrb5 did the same); a TGT the caller or a cache gave is theirs.
	if a.kt != nil && a.TGT != nil && !time.Now().Add(time.Minute).Before(a.TGT.EndTime) {
		a.TGT = nil
	}
	if a.TGT == nil {
		switch {
		case a.Tickets != nil:
			if a.TGT, err = a.Tickets.Lookup("krbtgt/"+realm+"@"+realm, time.Now()); err != nil {
				return nil, nil, fmt.Errorf("krb: no ticket for %s and no usable TGT: %w", spn, err)
			}
		case a.kt != nil:
			if a.TGT, err = cl.TGTWithKeytab(ctx, a.user+"@"+a.realm, a.kt); err != nil {
				return nil, nil, fmt.Errorf("krb: keytab login: %w", err)
			}
		default:
			return nil, nil, errors.New("krb: no ticket-granting ticket")
		}
	}
	c, err := cl.ServiceTicket(ctx, a.TGT, spn)
	if err != nil {
		return nil, nil, fmt.Errorf("krb: service ticket for %s: %w", spn, err)
	}
	return cl, c, nil
}

// Initiator implements client.Authenticator.
func (a *Authenticator) Initiator(host string) (client.Initiator, error) {
	spn := a.SPN
	if spn == "" {
		if host == "" {
			return nil, errors.New("krb: no server name for the service principal")
		}
		if net.ParseIP(strings.Trim(host, "[]")) != nil {
			return nil, fmt.Errorf("krb: %q is an address: Kerberos needs the server's name (cifs/<name>)", host)
		}
		spn = "cifs/" + host
	}
	return &Initiator{Auth: a, TargetSPN: spn}, nil
}

// Initiator is one Kerberos GSS-API context. It satisfies smb.GSSInitiator, and
// the optional Complete and VerifyMIC of that interface.
type Initiator struct {
	Auth      *Authenticator
	TargetSPN string

	in      *krb5.Initiator
	ctx     *krb5.Context
	started bool
}

var oidKRB5 = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}

// OID is the Kerberos V5 mechanism.
func (i *Initiator) OID() asn1.ObjectIdentifier { return oidKRB5 }

// Complete reports that the AP-REP has been accepted.
func (i *Initiator) Complete() bool { return i.ctx != nil }

// InitSecContext gets the service ticket and returns the GSS-API token that
// carries the AP-REQ (RFC 4121 section 4.1).
func (i *Initiator) InitSecContext() ([]byte, error) {
	if i.Auth == nil {
		return nil, errors.New("krb: no Kerberos client")
	}
	if i.TargetSPN == "" {
		return nil, errors.New("krb: no target service principal")
	}
	if i.started {
		return nil, errors.New("krb: the context was already started")
	}
	i.started = true
	ctx, cancel := context.WithTimeout(context.Background(), kdcTimeout)
	defer cancel()
	cl, cred, err := i.Auth.serviceTicket(ctx, i.TargetSPN)
	if err != nil {
		return nil, err
	}
	in, err := cl.Initiate(cred)
	if err != nil {
		return nil, fmt.Errorf("krb: AP-REQ: %w", err)
	}
	i.in = in
	return in.Token(), nil
}

// AcceptSecContext reads the AP-REP the server sends back (or its KRB-ERROR),
// proves it answers our authenticator, and takes the context key from it.
func (i *Initiator) AcceptSecContext(sc []byte) ([]byte, error) {
	if !i.started || i.in == nil || i.ctx != nil {
		return nil, errors.New("krb: no context is waiting for a token")
	}
	ctx, err := i.in.Finish(sc)
	if err != nil {
		return nil, fmt.Errorf("krb: %w", err)
	}
	i.ctx = ctx
	return nil, nil
}

// SessionKey is the context key, whole: the acceptor's subkey when the AP-REP
// carried one, else the one this initiator sent. Empty before the context is
// complete. It is a secret: never log it.
func (i *Initiator) SessionKey() []byte {
	if i.ctx == nil {
		return nil
	}
	return i.ctx.SessionKey()
}

// Sum is GSS_GetMIC (RFC 4121 section 4.2.6.1) from the initiator, sequence 0.
func (i *Initiator) Sum(msg []byte) []byte {
	if i.ctx == nil {
		return nil
	}
	if msg == nil {
		msg = []byte{}
	}
	// MIC returns nil with its error (a signing failure no complete context
	// reaches): nil is the engine's "no signature", so the error adds nothing.
	mic, _ := i.ctx.MIC(msg)
	return mic
}

// VerifyMIC checks the acceptor's MIC over msg.
func (i *Initiator) VerifyMIC(msg, mic []byte) error {
	if i.ctx == nil {
		return errors.New("krb: no context")
	}
	if msg == nil {
		msg = []byte{}
	}
	if err := i.ctx.VerifyMIC(msg, mic); err != nil {
		return fmt.Errorf("krb: the MIC does not verify: %w", err)
	}
	return nil
}
