package interop

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Real Samba and a real MIT KDC, in one container: the judge of what the
// in-house client engine sends. The in-repo server accepts what it was written
// to accept; Samba (smbd 4.22) is a second implementation of [MS-SMB2] and of
// the Kerberos mechanism of RFC 4121, and the MIT KDC a second one of RFC 4120.
//
// The tests need a container engine and run only with SMB_INTEROP=1. The
// engine is docker, or whatever SMB_INTEROP_ENGINE names (podman, rootless,
// takes the same arguments).

const (
	host  = "smb.example.test"
	realm = "EXAMPLE.TEST"
	user  = "alice"
	pass  = "Interop-pw-1" // a throwaway password of a throwaway principal
	share = "share"
	image = "smbkrb-interop"
)

func needInterop(t testing.TB) {
	t.Helper()
	if os.Getenv("SMB_INTEROP") != "1" {
		t.Skip("set SMB_INTEROP=1 to run against Samba and an MIT KDC in containers (Docker)")
	}
	if _, err := exec.LookPath(engine()); err != nil {
		t.Skipf("%s is not installed", engine())
	}
}

// engine is the container CLI the tests run.
func engine() string {
	if e := os.Getenv("SMB_INTEROP_ENGINE"); e != "" {
		return e
	}
	return "docker"
}

type out struct {
	stdout, stderr string
	code           int
}

func (o out) String() string { return strings.TrimSpace(o.stdout + o.stderr) }

// docker runs the docker CLI. A command that runs and fails is not an error:
// its code says so.
func docker(ctx context.Context, stdin []byte, args ...string) (out, error) {
	cmd := exec.CommandContext(ctx, engine(), args...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	} else {
		cmd.Stdin = nil
	}
	err := cmd.Run()
	o := out{stdout: so.String(), stderr: se.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		o.code = ee.ExitCode()
		return o, nil
	}
	return o, err
}

var (
	buildOnce sync.Once
	buildErr  error
	boxSeq    atomic.Int64
)

func buildImage(ctx context.Context) error {
	buildOnce.Do(func() {
		o, err := docker(ctx, nil, "build", "-q", "-t", image, "-f", "docker/Dockerfile", "docker")
		if err != nil || o.code != 0 {
			buildErr = fmt.Errorf("docker build: %v %s", err, o)
		}
	})
	return buildErr
}

// box is a running container: smbd on one published port, the KDC on another.
type box struct {
	t        testing.TB
	name     string
	SMB, KDC string // host:port on 127.0.0.1
	etype    string // MIT KDC key type; empty = aes256-cts-hmac-sha1-96
}

func (b *box) enctype() string {
	if b.etype == "" {
		return "aes256-cts-hmac-sha1-96"
	}
	return b.etype
}

func newBox(t testing.TB) *box {
	t.Helper()
	needInterop(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := buildImage(ctx); err != nil {
		t.Fatal(err)
	}
	b := &box{t: t, name: fmt.Sprintf("smbkrb-interop-%d-%d", os.Getpid(), boxSeq.Add(1))}
	o, err := docker(ctx, nil, "run", "-d", "--name", b.name, "--hostname", host,
		"-p", "127.0.0.1::445/tcp", "-p", "127.0.0.1::88/tcp", image, "sleep", "infinity")
	if err != nil || o.code != 0 {
		t.Fatalf("docker run: %v %s", err, o)
	}
	t.Cleanup(func() { _, _ = docker(context.Background(), nil, "rm", "-f", b.name) })
	b.SMB, b.KDC = b.port(ctx, "445"), b.port(ctx, "88")
	return b
}

func (b *box) port(ctx context.Context, p string) string {
	b.t.Helper()
	o, err := docker(ctx, nil, "port", b.name, p+"/tcp")
	if err != nil || o.code != 0 {
		b.t.Fatalf("docker port %s: %v %s", p, err, o)
	}
	for _, l := range strings.Split(o.stdout, "\n") {
		if strings.HasPrefix(l, "127.0.0.1:") {
			if _, _, err := net.SplitHostPort(l); err == nil {
				return strings.TrimSpace(l)
			}
		}
	}
	b.t.Fatalf("no 127.0.0.1 binding of %s in %q", p, o.stdout)
	return ""
}

func (b *box) run(ctx context.Context, stdin []byte, args ...string) out {
	b.t.Helper()
	a := []string{"exec"}
	if stdin != nil {
		a = append(a, "-i")
	}
	o, err := docker(ctx, stdin, append(append(a, b.name), args...)...)
	if err != nil {
		b.t.Fatalf("%v: %v", args, err)
	}
	return o
}

func (b *box) must(ctx context.Context, stdin []byte, args ...string) out {
	b.t.Helper()
	o := b.run(ctx, stdin, args...)
	if o.code != 0 {
		b.t.Fatalf("%s: exit %d: %s", strings.Join(args, " "), o.code, o)
	}
	return o
}

func (b *box) write(ctx context.Context, path, mode string, data []byte) {
	b.t.Helper()
	b.must(ctx, nil, "mkdir", "-p", filepath.Dir(path))
	b.must(ctx, data, "tee", path)
	b.must(ctx, nil, "chmod", mode, path)
}

// copyOut returns a file of the container.
func (b *box) copyOut(ctx context.Context, path string) []byte {
	b.t.Helper()
	d := b.t.TempDir()
	dst := filepath.Join(d, "f")
	if o, err := docker(ctx, nil, "cp", b.name+":"+path, dst); err != nil || o.code != 0 {
		b.t.Fatalf("docker cp %s: %v %s", path, err, o)
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		b.t.Fatal(err)
	}
	return data
}

func smbConf(encrypt string) string {
	return fmt.Sprintf(`[global]
  workgroup = WORKGROUP
  netbios name = SMBHOST
  server role = standalone server
  security = user
  realm = %s
  kerberos method = dedicated keytab
  dedicated keytab file = /etc/samba/cifs.keytab
  username map = /etc/samba/usermap
  map to guest = never
  disable netbios = yes
  smb ports = 445
  server smb encrypt = %s
  log file = /var/log/samba/log.smbd
  max log size = 0

[%s]
  path = /srv/%s
  read only = no
  force user = %s
`, realm, encrypt, share, share, user)
}

// serverKrb5Conf is the container's own, for smbd and the MIT tools.
const serverKrb5Conf = `[libdefaults]
  default_realm = EXAMPLE.TEST
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
  udp_preference_limit = 1

[realms]
  EXAMPLE.TEST = {
    kdc = 127.0.0.1:88
  }

[domain_realm]
  smb.example.test = EXAMPLE.TEST
`

// kdcEnctype is the one key type the MIT KDC makes keys of (the box's
// supported_enctypes), set by the test before serve: aes128-cts-hmac-sha1-96 or
// aes256-cts-hmac-sha1-96.
func kdcConf(enctype string) string {
	return fmt.Sprintf(`[kdcdefaults]
  kdc_ports = 88
  kdc_tcp_ports = 88

[realms]
  EXAMPLE.TEST = {
    database_name = /var/lib/krb5kdc/principal
    key_stash_file = /etc/krb5kdc/.k5.EXAMPLE.TEST
    max_life = 10h 0m 0s
    max_renewable_life = 7d 0h 0m 0s
    supported_enctypes = %s:normal
  }
`, enctype)
}

// serve installs the user, the share, the user map and the keytab, and starts
// smbd. With a nil keytab the box also becomes the KDC of the realm and the
// keytab comes from it; with one, the KDC is somebody else's (go-authn/kdc).
func (b *box) serve(ctx context.Context, keytab []byte) {
	b.t.Helper()
	b.write(ctx, "/etc/krb5.conf", "644", []byte(serverKrb5Conf))
	b.must(ctx, nil, "useradd", "-m", user)
	b.must(ctx, []byte(pass+"\n"+pass+"\n"), "smbpasswd", "-a", "-s", user)
	b.must(ctx, nil, "mkdir", "-p", "/srv/"+share, "/var/log/samba")
	b.must(ctx, nil, "chmod", "777", "/srv/"+share)
	b.write(ctx, "/srv/"+share+"/hello.txt", "644", []byte("hello\n"))
	b.write(ctx, "/etc/samba/usermap", "644", []byte(user+" = "+user+"@"+realm+"\n"))
	if keytab == nil {
		b.write(ctx, "/etc/krb5kdc/kdc.conf", "644", []byte(kdcConf(b.enctype())))
		b.must(ctx, nil, "kdb5_util", "create", "-s", "-r", realm, "-P", "master-"+pass)
		b.must(ctx, nil, "kadmin.local", "-q", "addprinc -pw "+pass+" "+user)
		b.must(ctx, nil, "kadmin.local", "-q", "addprinc -randkey cifs/"+host)
		b.must(ctx, nil, "kadmin.local", "-q", "ktadd -k /etc/samba/cifs.keytab cifs/"+host)
		b.spawn(ctx, "krb5kdc", "-n")
	} else {
		b.write(ctx, "/etc/samba/cifs.keytab", "600", keytab)
	}
	b.setEncrypt(ctx, "desired")
	b.spawn(ctx, "smbd", "--foreground", "--no-process-group")
	for i := 0; ; i++ {
		if b.run(ctx, nil, "smbcontrol", "smbd", "ping").code == 0 {
			break
		}
		if i == 100 {
			b.t.Fatalf("smbd did not come up:\n%s", b.run(ctx, nil, "cat", "/var/log/samba/log.smbd"))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (b *box) spawn(ctx context.Context, args ...string) {
	b.t.Helper()
	o, err := docker(ctx, nil, append([]string{"exec", "-d", b.name}, args...)...)
	if err != nil || o.code != 0 {
		b.t.Fatalf("spawn %v: %v %s", args, err, o)
	}
}

// setEncrypt rewrites smb.conf with the given "server smb encrypt" and makes
// smbd read it: the next session takes the new value.
func (b *box) setEncrypt(ctx context.Context, mode string) {
	b.t.Helper()
	b.write(ctx, "/etc/samba/smb.conf", "644", []byte(smbConf(mode)))
	b.must(ctx, nil, "testparm", "-s", "--suppress-prompt")
	if b.run(ctx, nil, "smbcontrol", "smbd", "ping").code == 0 {
		b.must(ctx, nil, "smbcontrol", "smbd", "reload-config")
	}
}

// versions are what was tested, for the log and the release notes.
func (b *box) versions(ctx context.Context) string {
	o := b.must(ctx, nil, "dpkg-query", "-W", "-f=${Package} ${Version}\n", "samba", "krb5-kdc")
	return strings.ReplaceAll(strings.TrimSpace(o.stdout), "\n", "; ")
}

// clientKrb5Conf is the host side krb5.conf, with the KDC at addr.
func clientKrb5Conf(t testing.TB, kdc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "krb5.conf")
	conf := fmt.Sprintf(`[libdefaults]
  default_realm = %s
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
  udp_preference_limit = 1

[realms]
  %s = {
    kdc = %s
  }

[domain_realm]
  %s = %s
`, realm, realm, kdc, host, realm)
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func ctxMin(t testing.TB) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return c
}
