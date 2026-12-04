// Copyright (c) 2026, go-filesystems
// SPDX-License-Identifier: BSD-3-Clause

package smb_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	fssmb "github.com/go-filesystems/smb"
)

// Known answers for the AES-128-CCM the SMB 3.0 and 3.0.2 transform uses
// ([MS-SMB2] 3.1.4.3: an 11-byte nonce, a 16-byte tag), from Project
// Wycheproof's aes_ccm_test.json (c2sp/wycheproof, group ivSize 88, keySize
// 128, tagSize 128, tcId 260 and 261, both "valid"). A round trip through the
// same implementation proves nothing about the cipher; these do.
func TestAES128CCMKnownAnswers(t *testing.T) {
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name, key, iv, aad, msg, ct, tag string
	}{
		{"wycheproof 260 (additional data only)", "7a970406a747c2327ecbc8b107a190cd", "99b079de952d60da0d034b", "2f080b2deb6644ef", "", "", "9dca9ba441013ce9fc0ac3dbf414626d"},
		{"wycheproof 261 (one block of message)", "acab31483d9de4ad77f4e63fe41b57ae", "5c0939e71bae1a9de167d4", "", "e4d72b2f7cb69bc54a49f4d5cea4f23a", "0c506843ba7bd2dc4578e6bb83fd0c8d", "c275373037635bae294f99c8e46964b3"},
	} {
		a, err := fssmb.NewCCM(h(tc.key))
		if err != nil {
			t.Fatal(err)
		}
		if a.NonceSize() != 11 || a.Overhead() != 16 {
			t.Fatalf("%s: nonce %d, tag %d, want 11 and 16", tc.name, a.NonceSize(), a.Overhead())
		}
		want := append(h(tc.ct), h(tc.tag)...)
		if got := a.Seal(nil, h(tc.iv), h(tc.msg), h(tc.aad)); !bytes.Equal(got, want) {
			t.Errorf("%s: Seal = %x, want %x", tc.name, got, want)
		}
		pt, err := a.Open(nil, h(tc.iv), want, h(tc.aad))
		if err != nil || !bytes.Equal(pt, h(tc.msg)) {
			t.Errorf("%s: Open = %x, %v", tc.name, pt, err)
		}
	}
}
