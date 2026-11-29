package smb_test

import (
	"context"
	"strings"
	"testing"

	"github.com/go-filesystems/smb/client"
	"github.com/go-filesystems/smb/client/smbc"
)

func TestParseEngine(t *testing.T) {
	for in, want := range map[string]client.Engine{"": client.EngineOwn, "own": client.EngineOwn, "go-smb2": client.EngineGoSMB2} {
		got, err := client.ParseEngine(in)
		if err != nil || got != want {
			t.Errorf("ParseEngine(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := client.ParseEngine("smbclient"); err == nil {
		t.Error("an unknown engine was accepted")
	}
}

// engineRun dials, lists and runs the probe on one engine and returns the
// notices it printed.
func engineRun(t *testing.T, eng client.Engine) []string {
	t.Helper()
	addr, srv := serve(t)
	if err := srv.Share("disk", clientTree(t)); err != nil {
		t.Fatal(err)
	}
	tg, err := client.ParseUNC("//" + addr + "/disk")
	if err != nil {
		t.Fatal(err)
	}
	var notes []string
	o := client.Options{
		Auth:   client.NTLM{Credentials: client.Credentials{User: "alice", Password: "hunter2"}},
		Engine: eng,
		Notify: func(m string) { notes = append(notes, m) },
	}
	s, err := client.Dial(context.Background(), tg, o)
	if err != nil {
		t.Fatalf("engine %q: %v", eng, err)
	}
	if !s.Encrypted() {
		t.Errorf("engine %q: the session is not encrypted by default", eng)
	}
	sh, err := s.Mount(tg.Share)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sh.ReadDir(""); err != nil {
		t.Errorf("engine %q: ReadDir: %v", eng, err)
	}
	sh.Close()
	s.Close()
	return notes
}

// The default engine is the in-house one: it works, and it prints no notice.
func TestDefaultEngineIsOwnAndSilent(t *testing.T) {
	if notes := engineRun(t, ""); len(notes) != 0 {
		t.Errorf("the default engine printed %q", notes)
	}
	if notes := engineRun(t, client.EngineOwn); len(notes) != 0 {
		t.Errorf("EngineOwn printed %q", notes)
	}
}

// The opt-out still works and says it is deprecated, once per Dial.
func TestGoSMB2EngineOptOutNotifies(t *testing.T) {
	notes := engineRun(t, client.EngineGoSMB2)
	if len(notes) != 1 || notes[0] != client.DeprecationNotice || !strings.Contains(notes[0], "deprecated") {
		t.Errorf("notices = %q, want the deprecation notice once", notes)
	}
}

func TestUnknownEngineIsRefused(t *testing.T) {
	tg, _ := client.ParseUNC("//127.0.0.1:1/disk")
	_, err := client.Dial(context.Background(), tg, client.Options{Auth: client.NTLM{Credentials: client.Credentials{User: "a"}}, Engine: "nope"})
	if err == nil || !strings.Contains(err.Error(), "unknown engine") {
		t.Fatalf("unknown engine: %v", err)
	}
}

// smbc: --engine selects, the default is silent, go-smb2 warns, a typo is a
// usage error, and --allow-unencrypted still warns.
func TestSmbcEngineFlag(t *testing.T) {
	addr, srv := serve(t)
	if err := srv.Share("disk", clientTree(t)); err != nil {
		t.Fatal(err)
	}
	cf := credFile(t, "alice", "hunter2")
	unc := "//" + addr + "/disk"

	_, errb, code := smbcRun(t, "ls", "--credentials-file", cf, unc)
	if code != 0 || strings.Contains(errb, "deprecated") {
		t.Fatalf("default engine: exit %d, stderr %q", code, errb)
	}
	_, errb, code = smbcRun(t, "ls", "--engine=go-smb2", "--credentials-file", cf, unc)
	if code != 0 || !strings.Contains(errb, "go-smb2 engine is deprecated") {
		t.Fatalf("--engine=go-smb2: exit %d, stderr %q", code, errb)
	}
	_, _, code = smbcRun(t, "ls", "--engine=nope", "--credentials-file", cf, unc)
	if code != smbc.ExitUsage {
		t.Fatalf("--engine=nope: exit %d, want %d", code, smbc.ExitUsage)
	}
	_, errb, code = smbcRun(t, "ls", "--allow-unencrypted", "--credentials-file", cf, unc)
	if code != 0 || !strings.Contains(errb, "--allow-unencrypted") {
		t.Fatalf("--allow-unencrypted: exit %d, stderr %q", code, errb)
	}
}
