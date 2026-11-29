package smb

import (
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"time"
)

// TestOpenRaw sends a CREATE (open existing, attributes only) for the SMB name
// exactly as given, skipping the client's own path check, and returns the size
// the server reports: the server must resolve a climbing name itself.
func (s *ClientShare) TestOpenRaw(ctx context.Context, name string) (int64, error) {
	r, err := s.rt(ctx, cmdCreate, 1, clCreateRequest(name, accReadAttributes|accSynchronize, 0, uint32(dispOpen), optOpenReparse), "CREATE")
	if err != nil {
		return 0, err
	}
	c, err := parseCreateResp(r.msg)
	r.release()
	if err != nil {
		return 0, err
	}
	s.closeID(ctx, c.id)
	return int64(c.eof), nil
}

// TestMkdir creates the directory p (CREATE, FILE_CREATE | FILE_DIRECTORY_FILE).
// The in-house client has no Mkdir of its own; the server tests need one.
func (s *ClientShare) TestMkdir(ctx context.Context, p string) error {
	cr, err := s.open(ctx, p, accReadAttributes|accSynchronize, attrDirectory, dispCreate, optDirectory)
	if err != nil {
		return err
	}
	return s.closeID(ctx, cr.id)
}

// TestChtimes sets the access and write times of p (SET_INFO,
// FileBasicInformation); a zero time is left as it is.
func (s *ClientShare) TestChtimes(ctx context.Context, p string, atime, mtime time.Time) error {
	const accWriteAttributes = 0x100
	cr, err := s.open(ctx, p, accWriteAttributes|accSynchronize, 0, dispOpen, 0)
	if err != nil {
		return err
	}
	defer s.closeID(context.WithoutCancel(ctx), cr.id)
	ft := func(t time.Time) uint64 {
		if t.IsZero() {
			return 0
		}
		return uint64(t.Unix()+11644473600)*10_000_000 + uint64(t.Nanosecond()/100)
	}
	b := make([]byte, 32+40)
	binary.LittleEndian.PutUint16(b[0:], 33)
	b[2], b[3] = 1, 4 // SMB2_0_INFO_FILE, FileBasicInformation
	binary.LittleEndian.PutUint32(b[4:], 40)
	binary.LittleEndian.PutUint16(b[8:], headerLen+32)
	copy(b[16:], cr.id[:])
	binary.LittleEndian.PutUint64(b[32+8:], ft(atime))
	binary.LittleEndian.PutUint64(b[32+16:], ft(mtime))
	r, err := s.rt(ctx, cmdSetInfo, 1, b, "SET_INFO")
	r.release()
	return err
}

// OfferAES256 makes the client offer only the AES-256 ciphers, so a test can
// reach the path where the whole GSS key is the KDF input ([MS-SMB2] 3.2.5.3.1).
func OfferAES256(o ClientOptions) ClientOptions {
	o.ciphers = []uint16{cipherAES256GCM, cipherAES256CCM}
	return o
}

// OfferAES128 offers only the AES-128 ciphers.
func OfferAES128(o ClientOptions) ClientOptions {
	o.ciphers = []uint16{cipherAES128GCM, cipherAES128CCM}
	return o
}

// ParseNegTokenResp exposes the NegTokenResp parser to the fuzz target.
func ParseNegTokenResp(b []byte) error { _, err := parseNegTokenResp(b); return err }

// NTLMGSS is an NTLMv2 exchange presented as a generic GSS initiator, so the
// tests can drive the generic (SPNEGO, multi-leg) client path with a mechanism
// the in-repo server speaks. It has the method set of GSSInitiator plus
// Complete and VerifyMIC. Tests embed it to break one method at a time.
type NTLMGSS struct {
	n    *clNTLM
	done bool
}

// NewNTLMGSS makes an NTLM GSS initiator for the service name spn.
func NewNTLMGSS(user, password, domain, spn string) *NTLMGSS {
	return &NTLMGSS{n: newCLNTLM(user, password, domain, spn)}
}

func (g *NTLMGSS) OID() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
}

func (g *NTLMGSS) InitSecContext() ([]byte, error) { return g.n.type1(), nil }

func (g *NTLMGSS) AcceptSecContext(sc []byte) ([]byte, error) {
	c, err := parseChallenge(sc)
	if err != nil {
		return nil, err
	}
	out, err := g.n.authenticate(sc, c)
	if err != nil {
		return nil, err
	}
	g.done = true
	return out, nil
}

func (g *NTLMGSS) Sum(bs []byte) []byte { return g.n.mechListMIC(bs) }

func (g *NTLMGSS) SessionKey() []byte { return g.n.exported }

func (g *NTLMGSS) Complete() bool { return g.done }

func (g *NTLMGSS) VerifyMIC(msg, mic []byte) error {
	if !g.n.serverMICOK(mic, msg) {
		return errors.New("the server's mechListMIC is wrong")
	}
	return nil
}
