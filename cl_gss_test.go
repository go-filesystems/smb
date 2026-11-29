package smb_test

import (
	"strings"
	"testing"

	fssmb "github.com/go-filesystems/smb"
)

func gssResp(fields ...[]byte) []byte {
	var body []byte
	for _, f := range fields {
		body = append(body, f...)
	}
	seq := append([]byte{0x30, byte(len(body))}, body...)
	return append([]byte{0xA1, byte(len(seq))}, seq...)
}

func TestParseNegTokenResp(t *testing.T) {
	state := func(n byte) []byte { return []byte{0xA0, 0x03, 0x0A, 0x01, n} }
	mech := []byte{0xA1, 0x04, 0x06, 0x02, 0x2a, 0x03}
	tok := []byte{0xA2, 0x05, 0x04, 0x03, 1, 2, 3}
	mic := []byte{0xA3, 0x04, 0x04, 0x02, 9, 9}

	for name, b := range map[string][]byte{
		"complete":   gssResp(state(0), mech, tok, mic),
		"empty":      gssResp(),
		"state only": gssResp(state(1)),
	} {
		if err := fssmb.ParseNegTokenResp(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"nothing":         nil,
		"not a resp":      {0x60, 0x00},
		"trailing":        append(gssResp(), 0),
		"state twice":     gssResp(state(0), state(1)),
		"state too large": gssResp(state(9)),
		"unknown field":   gssResp([]byte{0xA5, 0x00}),
		"bad token":       gssResp([]byte{0xA2, 0x02, 0x05, 0x00}),
		"overrun":         {0xA1, 0x20, 0x30, 0x1e},
		"bad mech":        gssResp([]byte{0xA1, 0x02, 0x04, 0x00}),
		"bad mic":         gssResp([]byte{0xA3, 0x02, 0x06, 0x00}),
		"not a sequence":  {0xA1, 0x02, 0x04, 0x00},
	} {
		if err := fssmb.ParseNegTokenResp(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A refusal is asserted by its text: a field whose own length is wrong is not
// reported as a malformed field of its kind.
func TestParseNegTokenRespRefusalText(t *testing.T) {
	for name, tc := range map[string]struct {
		b    []byte
		want string
	}{
		"a field that runs past the end": {gssResp([]byte{0xA2, 0x09, 0x04}), "runs past the end"},
		"a field of no known kind":       {gssResp([]byte{0xA5, 0x00}), "field 0xa5"},
		"a field twice":                  {gssResp([]byte{0xA0, 0x03, 0x0A, 0x01, 0}, []byte{0xA0, 0x03, 0x0A, 0x01, 0}), "twice"},
		"a state out of range":           {gssResp([]byte{0xA0, 0x03, 0x0A, 0x01, 9}), "bad negState"},
		"a mech that is no OID":          {gssResp([]byte{0xA1, 0x02, 0x04, 0x00}), "bad supportedMech"},
		"a token that is no octets":      {gssResp([]byte{0xA2, 0x02, 0x05, 0x00}), "bad responseToken"},
		"a MIC that is no octets":        {gssResp([]byte{0xA3, 0x02, 0x06, 0x00}), "bad mechListMIC"},
		"not a NegTokenResp":             {[]byte{0x60, 0x00}, "not a NegTokenResp"},
		"not a SEQUENCE":                 {[]byte{0xA1, 0x02, 0x04, 0x00}, "not a SEQUENCE"},
	} {
		err := fssmb.ParseNegTokenResp(tc.b)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func FuzzParseNegTokenResp(f *testing.F) {
	f.Add(gssResp([]byte{0xA0, 0x03, 0x0A, 0x01, 0x01}, []byte{0xA2, 0x05, 0x04, 0x03, 1, 2, 3}))
	f.Add([]byte{0xA1, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		fssmb.ParseNegTokenResp(b)
	})
}
