module github.com/go-filesystems/smb/interop

// A module of its own: the interop tests need Docker, and nothing of them may
// reach the core module's dependencies.
go 1.27.4

require (
	github.com/go-authn/directory v0.27.0
	github.com/go-authn/kdc v0.13.0
	github.com/go-authn/krb5 v0.6.2
	github.com/go-filesystems/smb v0.22.0
	github.com/jcmturner/gokrb5/v8 v8.4.4
)

require (
	github.com/go-authn/ldap v0.15.0 // indirect
	github.com/go-filesystems/hostcopy v0.1.0 // indirect
	github.com/go-filesystems/inflight v0.7.0 // indirect
	github.com/go-filesystems/interface v0.6.0 // indirect
	github.com/hashicorp/go-uuid v1.0.4 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
	github.com/jcmturner/dnsutils/v2 v2.0.0 // indirect
	github.com/jcmturner/gofork v1.7.6 // indirect
	github.com/jcmturner/goidentity/v6 v6.0.1 // indirect
	github.com/jcmturner/rpc/v2 v2.0.3 // indirect
	github.com/quic-go/quic-go v0.66.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/go-filesystems/smb => ../
