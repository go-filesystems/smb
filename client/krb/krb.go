// Package krb is the Kerberos Authenticator of the SMB client: a GSS-API
// initiator ([RFC 4121]) that the in-house engine drives through SPNEGO
// ([RFC 4178]). It lives in a package of its own so that the SMB core and the
// client package carry no Kerberos library: only a program that imports this
// one links gokrb5.
//
// The initiator asks the KDC (through gokrb5) for a service ticket for
// cifs/<host>, sends an AP-REQ with a fresh authenticator subkey and mutual
// authentication, checks the AP-REP against the authenticator it sent
// (RFC 4120 section 3.2.5: the client time and microseconds come back) and
// takes the acceptor's subkey as the context key, the one a Windows or Samba
// server derives its SMB keys from ([MS-KILE] 3.1.1.2). Without an acceptor
// subkey the context key is the initiator's, as RFC 4121 section 2 has it.
package krb

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-filesystems/smb/client"
	gclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Authenticator is a client.Authenticator that logs in with Kerberos.
type Authenticator struct {
	cl *gclient.Client
	// SPN overrides the service principal, "cifs/<host>" by default.
	SPN string
}

// maxCCache bounds a credential cache this package reads.
const maxCCache = 4 << 20

// New is an Authenticator over a gokrb5 client the caller has set up (a
// password, a keytab or a ccache).
func New(cl *gclient.Client) *Authenticator { return &Authenticator{cl: cl} }

// FromCCache uses the TGT in a credential cache. An empty path reads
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
	cl, err := gclient.NewFromCCache(cc, cfg)
	if err != nil {
		return nil, fmt.Errorf("krb: ccache %s: %w", path, err)
	}
	return &Authenticator{cl: cl}, nil
}

// FromKeytab logs user@realm in with the keys of a keytab.
func FromKeytab(keytabPath, user, realm, krb5conf string) (*Authenticator, error) {
	cfg, err := loadConfig(krb5conf)
	if err != nil {
		return nil, err
	}
	kt, err := keytab.Load(keytabPath)
	if err != nil {
		return nil, fmt.Errorf("krb: keytab %s: %w", keytabPath, err)
	}
	return &Authenticator{cl: gclient.NewWithKeytab(user, realm, kt, cfg)}, nil
}

func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		if path = os.Getenv("KRB5_CONFIG"); path == "" {
			path = "/etc/krb5.conf"
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("krb: %w", err)
	}
	return cfg, nil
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

// loadCCache reads a credential cache, bounded in size. gokrb5's parser indexes
// the bytes it is given without checking their length (an empty or a truncated
// file panics it, jcmturner/gokrb5#524), so a panic is turned into an error
// here: the file is the user's own, but a half-written cache is an everyday event.
func loadCCache(path string) (cc *credentials.CCache, err error) {
	if strings.Contains(path, ":") && !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("krb: credential cache %q: only FILE caches are supported", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("krb: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("krb: %w", err)
	}
	if st.Size() > maxCCache {
		return nil, fmt.Errorf("krb: credential cache %s is larger than %d bytes", path, maxCCache)
	}
	b := make([]byte, st.Size())
	if _, err := readFull(f, b); err != nil {
		return nil, fmt.Errorf("krb: credential cache %s: %w", path, err)
	}
	return ParseCCache(b)
}

func readFull(f *os.File, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := f.Read(b[n:])
		n += m
		if err != nil {
			if n == len(b) {
				return n, nil
			}
			return n, err
		}
	}
	return n, nil
}

// ParseCCache parses the bytes of a credential cache without ever panicking.
func ParseCCache(b []byte) (cc *credentials.CCache, err error) {
	defer func() {
		if r := recover(); r != nil {
			cc, err = nil, fmt.Errorf("krb: malformed credential cache (%v)", r)
		}
	}()
	if len(b) < 2 {
		return nil, errors.New("krb: credential cache is empty or truncated")
	}
	cc = new(credentials.CCache)
	if err := cc.Unmarshal(b); err != nil {
		return nil, fmt.Errorf("krb: credential cache: %w", err)
	}
	return cc, nil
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
	return &Initiator{Client: a.cl, TargetSPN: spn}, nil
}

// Initiator is one Kerberos GSS-API context. It satisfies smb.GSSInitiator, and
// the optional Complete and VerifyMIC of that interface.
type Initiator struct {
	Client    *gclient.Client
	TargetSPN string

	sess    types.EncryptionKey // the ticket's session key: decrypts the AP-REP
	auth    types.Authenticator // as sent: the AP-REP echoes its time
	ctxKey  types.EncryptionKey // the context key, once complete
	acc     bool                // ctxKey is the acceptor's subkey
	done    bool
	started bool
}

var (
	oidKRB5   = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	oidMSKRB5 = asn1.ObjectIdentifier{1, 2, 840, 48018, 1, 2, 2}
)

// OID is the Kerberos V5 mechanism.
func (i *Initiator) OID() asn1.ObjectIdentifier { return oidKRB5 }

// Complete reports that the AP-REP has been accepted.
func (i *Initiator) Complete() bool { return i.done }

// InitSecContext gets the service ticket and returns the GSS-API token that
// carries the AP-REQ (RFC 4121 section 4.1).
func (i *Initiator) InitSecContext() ([]byte, error) {
	if i.Client == nil {
		return nil, errors.New("krb: no Kerberos client")
	}
	if i.TargetSPN == "" {
		return nil, errors.New("krb: no target service principal")
	}
	if i.started {
		return nil, errors.New("krb: the context was already started")
	}
	i.started = true
	tkt, key, err := i.Client.GetServiceTicket(i.TargetSPN)
	if err != nil {
		return nil, fmt.Errorf("krb: service ticket for %s: %w", i.TargetSPN, err)
	}
	auth, err := types.NewAuthenticator(i.Client.Credentials.Domain(), i.Client.Credentials.CName())
	if err != nil {
		return nil, err
	}
	et, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	if err := auth.GenerateSeqNumberAndSubKey(key.KeyType, et.GetKeyByteSize()); err != nil {
		return nil, err
	}
	// RFC 4121 section 4.1.1: the checksum field carries Bnd (16 zero bytes, no
	// channel bindings), the context flags and no delegation.
	cks := make([]byte, 24)
	cks[0] = 16
	fl := uint32(gssapi.ContextFlagMutual | gssapi.ContextFlagReplay | gssapi.ContextFlagSequence | gssapi.ContextFlagConf | gssapi.ContextFlagInteg)
	cks[20], cks[21], cks[22], cks[23] = byte(fl), byte(fl>>8), byte(fl>>16), byte(fl>>24)
	auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: cks}
	req, err := messages.NewAPReq(tkt, key, auth)
	if err != nil {
		return nil, fmt.Errorf("krb: AP-REQ: %w", err)
	}
	types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
	rb, err := req.Marshal()
	if err != nil {
		return nil, fmt.Errorf("krb: AP-REQ: %w", err)
	}
	i.sess, i.auth = key, auth
	i.ctxKey = auth.SubKey // until an acceptor subkey says otherwise
	return gssToken(tokIDAPReq, rb), nil
}

var (
	tokIDAPReq = [2]byte{0x01, 0x00}
	tokIDAPRep = [2]byte{0x02, 0x00}
	tokIDError = [2]byte{0x03, 0x00}
)

// gssToken frames a Kerberos message as the InitialContextToken of RFC 4121
// section 4.1: APPLICATION 0 { OID, TOK_ID, message }.
func gssToken(id [2]byte, msg []byte) []byte {
	oid, _ := asn1.Marshal(oidKRB5) // an OID of constants cannot fail to marshal
	body := append(append(oid, id[:]...), msg...)
	return append(append([]byte{0x60}, derLen(len(body))...), body...)
}

func derLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

// splitToken reads the framing of a GSS-API Kerberos token: the OID (either
// Kerberos one), the two-byte token id and the message after them.
func splitToken(b []byte) (id [2]byte, msg []byte, err error) {
	// APPLICATION 0, a length, then the mechanism OID: a hand-written read of
	// the three fixed shapes, every length checked against the buffer.
	if len(b) < 2 || b[0] != 0x60 {
		return id, nil, errors.New("krb: not a GSS-API token")
	}
	n, hdr := int(b[1]), 2
	if n >= 0x80 {
		c := n & 0x7F
		if c == 0 || c > 3 || len(b) < 2+c {
			return id, nil, errors.New("krb: bad token length")
		}
		n, hdr = 0, 2+c
		for _, x := range b[2:hdr] {
			n = n<<8 | int(x)
		}
	}
	if n != len(b)-hdr {
		return id, nil, errors.New("krb: the token length does not match its size")
	}
	body := b[hdr:]
	if len(body) < 2 || body[0] != 0x06 || int(body[1]) > len(body)-2 {
		return id, nil, errors.New("krb: the token has no mechanism OID")
	}
	oid, rest := body[2:2+int(body[1])], body[2+int(body[1]):]
	if !bytes.Equal(oid, oidKRB5DER) && !bytes.Equal(oid, oidMSKRB5DER) {
		return id, nil, errors.New("krb: the token's mechanism is not Kerberos")
	}
	if len(rest) < 2 {
		return id, nil, errors.New("krb: the token is too short")
	}
	copy(id[:], rest[:2])
	return id, rest[2:], nil
}

// the OID contents, DER, of the two Kerberos mechanisms
var (
	oidKRB5DER   = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
	oidMSKRB5DER = []byte{0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02}
)

// AcceptSecContext reads the AP-REP the server sends back (or its KRB-ERROR),
// proves it answers our authenticator, and takes the context key from it.
func (i *Initiator) AcceptSecContext(sc []byte) ([]byte, error) {
	if !i.started || i.done {
		return nil, errors.New("krb: no context is waiting for a token")
	}
	id, msg, err := splitToken(sc)
	if err != nil {
		return nil, err
	}
	switch id {
	case tokIDError:
		var ke messages.KRBError
		if err := ke.Unmarshal(msg); err != nil {
			return nil, fmt.Errorf("krb: the server sent an error token: %w", err)
		}
		return nil, fmt.Errorf("krb: the server refused the ticket: %s", ke.Error())
	case tokIDAPRep:
	default:
		return nil, fmt.Errorf("krb: token id %#02x%02x is not an AP-REP", id[0], id[1])
	}
	var rep messages.APRep
	if err := rep.Unmarshal(msg); err != nil {
		return nil, fmt.Errorf("krb: AP-REP: %w", err)
	}
	if rep.MsgType != msgtype.KRB_AP_REP {
		return nil, errors.New("krb: AP-REP has the wrong message type")
	}
	plain, err := crypto.DecryptEncPart(rep.EncPart, i.sess, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, fmt.Errorf("krb: AP-REP does not decrypt: %w", err)
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(plain); err != nil {
		return nil, fmt.Errorf("krb: AP-REP: %w", err)
	}
	// RFC 4120 section 3.2.5: the server proves it holds the session key by
	// returning the client's time and microseconds.
	if !part.CTime.Truncate(time.Second).Equal(i.auth.CTime.Truncate(time.Second)) || part.Cusec != i.auth.Cusec {
		return nil, errors.New("krb: the AP-REP does not answer this authenticator")
	}
	if len(part.Subkey.KeyValue) > 0 {
		if _, err := crypto.GetEtype(part.Subkey.KeyType); err != nil {
			return nil, fmt.Errorf("krb: the acceptor's subkey: %w", err)
		}
		i.ctxKey, i.acc = part.Subkey, true
	}
	i.done = true
	return nil, nil
}

// SessionKey is the context key, whole: the acceptor's subkey when the AP-REP
// carried one, else the one this initiator sent. Empty before the context is
// complete.
func (i *Initiator) SessionKey() []byte {
	if !i.done {
		return nil
	}
	return bytes.Clone(i.ctxKey.KeyValue)
}

// micFlags are the flags of a MIC token this side sends or expects: the
// acceptor-subkey bit says which of the two subkeys protects it (RFC 4121
// section 4.2.2).
func (i *Initiator) micFlags() byte {
	if i.acc {
		return gssapi.MICTokenFlagAcceptorSubkey
	}
	return 0
}

// Sum is GSS_GetMIC (RFC 4121 section 4.2.6.1) from the initiator, sequence 0.
func (i *Initiator) Sum(msg []byte) []byte {
	if !i.done {
		return nil
	}
	if msg == nil {
		msg = []byte{}
	}
	t := gssapi.MICToken{Flags: i.micFlags(), Payload: msg}
	if err := t.SetChecksum(i.ctxKey, keyusage.GSSAPI_INITIATOR_SIGN); err != nil {
		return nil
	}
	b, err := t.Marshal()
	if err != nil {
		return nil
	}
	return b
}

// VerifyMIC checks the acceptor's MIC over msg.
func (i *Initiator) VerifyMIC(msg, mic []byte) error {
	if !i.done {
		return errors.New("krb: no context")
	}
	var t gssapi.MICToken
	if err := t.Unmarshal(mic, true); err != nil {
		return err
	}
	if t.Flags&gssapi.MICTokenFlagSealed != 0 {
		return errors.New("krb: a MIC token must not be sealed")
	}
	if (t.Flags&gssapi.MICTokenFlagAcceptorSubkey != 0) != i.acc {
		return errors.New("krb: the MIC names a different subkey than the context uses")
	}
	if msg == nil {
		msg = []byte{}
	}
	t.Payload = msg
	ok, err := t.Verify(i.ctxKey, keyusage.GSSAPI_ACCEPTOR_SIGN)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("krb: the MIC does not verify")
	}
	return nil
}
