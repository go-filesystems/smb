package smb

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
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

// OfferDialect makes the client offer the one dialect d (0x0210, 0x0300 or
// 0x0302) and keep its session key, so an end-to-end test of a pre-3.1.1
// dialect can derive every key itself and check the wire against them.
func OfferDialect(o ClientOptions, d uint16) ClientOptions {
	o.dialect, o.keepKey = d, true
	return o
}

// SessionKey is the key OfferDialect kept; SigningKey the one the client signs with.
func (c *ClientConn) SessionKey() []byte { return c.kdfKey }
func (c *ClientConn) SigningKey() []byte { return c.signKey }

// NewCCM is the server's AES-CCM, 11-byte nonce and 16-byte tag, for a test that
// opens a captured TRANSFORM_HEADER message with keys it derived itself.
func NewCCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return newCCM(b, 11, 16)
}

// TestOpenID opens p with the given access mask and disposition (1 open, 2
// create, 5 overwrite-if) and returns the raw FileId, which the in-house client
// never shows.
func (s *ClientShare) TestOpenID(ctx context.Context, p string, access, disp uint32) ([16]byte, error) {
	cr, err := s.open(ctx, p, access|accSynchronize, 0x80, disp, optNonDirectory)
	return cr.id, err
}

// TestOpenDirID opens an existing directory with the access mask given and
// returns its raw FileId.
func (s *ClientShare) TestOpenDirID(ctx context.Context, p string, access uint32) ([16]byte, error) {
	cr, err := s.open(ctx, p, access|accSynchronize, 0, dispOpen, optDirectory)
	return cr.id, err
}

// TestCloseID closes a handle TestOpenID returned.
func (s *ClientShare) TestCloseID(ctx context.Context, id [16]byte) error {
	return s.closeID(ctx, id)
}

// TestIoctl sends an IOCTL with the given input and MaxOutputResponse and returns
// the status and the OUTPUT bytes of the answer (nil when it carries none), even
// for a status that is an error: the limits of a refused COPYCHUNK travel there.
func (s *ClientShare) TestIoctl(ctx context.Context, code uint32, id [16]byte, in []byte, maxOut uint32) (uint32, []byte, error) {
	body := make([]byte, 56, 56+len(in))
	binary.LittleEndian.PutUint16(body[0:], 57)
	binary.LittleEndian.PutUint32(body[4:], code)
	copy(body[8:], id[:])
	binary.LittleEndian.PutUint32(body[24:], headerLen+56)
	binary.LittleEndian.PutUint32(body[28:], uint32(len(in)))
	binary.LittleEndian.PutUint32(body[44:], maxOut)
	binary.LittleEndian.PutUint32(body[48:], 1) // SMB2_0_IOCTL_IS_FSCTL
	r, err := s.c.roundTrip(ctx, cmdIoctl, s.tid, creditCharge(max(len(in), int(maxOut))), append(body, in...), nil, false)
	if err != nil {
		return 0, nil, err
	}
	defer r.release()
	var out []byte
	if rb := r.msg[headerLen:]; len(rb) >= 48 && binary.LittleEndian.Uint16(rb) == 49 {
		off, n := int(binary.LittleEndian.Uint32(rb[32:])), int(binary.LittleEndian.Uint32(rb[36:]))
		if off >= headerLen && off+n <= len(r.msg) {
			out = append([]byte(nil), r.msg[off:off+n]...)
		}
	}
	return r.h.status, out, nil
}

// TestValidateNegotiate sends FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.31.4)
// for what this connection offered, with the client GUID changed when tamper is
// set, and returns the server's capabilities, GUID, security mode and dialect.
func (s *ClientShare) TestValidateNegotiate(ctx context.Context, tamper bool) (caps uint32, guid [16]byte, secMode, dialect uint16, err error) {
	in := make([]byte, 24, 26)
	binary.LittleEndian.PutUint32(in[0:], s.c.negCaps)
	g := s.c.negGuid
	if tamper {
		g[0] ^= 0xFF
	}
	copy(in[4:], g[:])
	binary.LittleEndian.PutUint16(in[20:], signingEnabled|signingRequired)
	binary.LittleEndian.PutUint16(in[22:], 1)
	in = binary.LittleEndian.AppendUint16(in, s.c.dialect)
	st, out, err := s.TestIoctl(ctx, 0x00140204, [16]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, in, 24)
	if err != nil {
		return 0, guid, 0, 0, err
	}
	if st != statusSuccess || len(out) != 24 {
		return 0, guid, 0, 0, &StatusError{"VALIDATE_NEGOTIATE_INFO", st}
	}
	copy(guid[:], out[4:20])
	return binary.LittleEndian.Uint32(out[0:]), guid, binary.LittleEndian.Uint16(out[20:]), binary.LittleEndian.Uint16(out[22:]), nil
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
