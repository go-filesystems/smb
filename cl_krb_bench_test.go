package smb_test

import (
	"os"
	"strconv"
	"testing"
	"time"

	smb2 "github.com/go-filesystems/go-smb2"
	gclient "github.com/jcmturner/gokrb5/v8/client"

	fssmb "github.com/go-filesystems/smb"
	smbclient "github.com/go-filesystems/smb/client"
	"github.com/go-filesystems/smb/client/krb"
)

// go2Krb5 is go-smb2's own Kerberos initiator behind the Authenticator
// interface: the reference the in-house engine is measured against.
type go2Krb5 struct {
	cl  *gclient.Client
	spn string
}

func (g go2Krb5) Initiator(string) (smbclient.Initiator, error) {
	return &smb2.Krb5Initiator{Client: g.cl, TargetSPN: g.spn}, nil
}

// TestKerberosSetupTiming times one session setup (TCP connect, negotiate,
// Kerberos SESSION_SETUP, tree connect, close) of each engine over loopback to
// the in-repo server, with a warm ticket cache: both hold the same gokrb5 client
// with its service ticket, so no KDC is asked and what is left is the client side
// protocol work. It runs only with SMB_BENCH=<rounds>, in interleaved rounds, and
// is not a pass/fail gate: it logs one line per engine per round. Measure at a
// 1-minute load of 8 or below.
func TestKerberosSetupTiming(t *testing.T) {
	rounds, _ := strconv.Atoi(os.Getenv("SMB_BENCH"))
	if rounds == 0 {
		t.Skip("set SMB_BENCH=<rounds> to time Kerberos session setup against go-smb2")
	}
	for _, enc := range []bool{false, true} {
		name := "signed"
		if enc {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(s *fssmb.Server) { s.EncryptData = enc })
			start, end := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
			tkt, key := mint(t, r.kt, "alice", krbSPN, start, end)
			cl := krbClient(t, "alice", tkt, key, start, end)
			a := krb.New(cl)
			engines := []struct {
				name string
				auth smbclient.Authenticator
				eng  smbclient.Engine
			}{
				{"own", a, smbclient.EngineOwn},
				{"go-smb2", go2Krb5{cl, krbSPN}, smbclient.EngineGoSMB2},
				{"own-AA", a, smbclient.EngineOwn}, // A/A control: same engine again, the noise floor
			}
			for round := 0; round < rounds; round++ {
				for i := range engines {
					e := engines[(i+round)%len(engines)] // alternate who goes first
					res := testing.Benchmark(func(b *testing.B) {
						b.ReportAllocs()
						for i := 0; i < b.N; i++ {
							ses, err := r.dialClient(ctx10(t), e.auth, smbclient.Options{
								Engine: e.eng, AllowUnencrypted: !enc, Notify: func(string) {},
							})
							if err != nil {
								b.Fatal(err)
							}
							sh, err := ses.Mount("disk")
							if err != nil {
								b.Fatal(err)
							}
							sh.Close()
							ses.Close()
						}
					})
					t.Logf("round %d  %-8s %8.0f us/op  %6d B/op  %5d allocs/op  (N=%d)", round, e.name,
						float64(res.NsPerOp())/1e3, res.AllocedBytesPerOp(), res.AllocsPerOp(), res.N)
				}
			}
		})
	}
}
