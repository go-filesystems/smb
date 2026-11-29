module github.com/go-filesystems/smb/interop

// A module of its own: the interop tests need Docker, and nothing of them may
// reach the core module's dependencies.
go 1.27.4

require (
	github.com/go-authn/directory v0.17.0
	github.com/go-authn/kdc v0.13.0
	github.com/go-filesystems/smb v0.21.0
	github.com/jcmturner/gokrb5/v8 v8.4.4
)

require (
	github.com/cloudsoda/sddl v0.0.0-20261105185302-1c8f96799263 // indirect
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/go-filesystems/go-smb2 v0.1.1 // indirect
	github.com/go-filesystems/hostcopy v0.1.0 // indirect
	github.com/go-filesystems/inflight v0.6.0 // indirect
	github.com/go-filesystems/interface v0.6.0 // indirect
	github.com/hashicorp/go-uuid v1.0.3 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
	github.com/jcmturner/dnsutils/v2 v2.0.0 // indirect
	github.com/jcmturner/gofork v1.7.6 // indirect
	github.com/jcmturner/goidentity/v6 v6.0.1 // indirect
	github.com/jcmturner/rpc/v2 v2.0.3 // indirect
	github.com/quic-go/quic-go v0.64.1 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

replace github.com/go-filesystems/smb => ../
