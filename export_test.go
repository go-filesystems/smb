package smb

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
