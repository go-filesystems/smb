package smb_test

import (
	"context"
	"errors"
	"os"
	"testing"

	fssmb "github.com/go-filesystems/smb"
)

// Two people on one server, judged by the in-house client.
//
// The interesting part is what the client makes of the refusal: the assertion
// is not "the server sent the number we chose" but "the client understood it as
// a permission" (STATUS_ACCESS_DENIED is os.ErrPermission). A share nobody may
// see is only useful if the client says why.
func TestAShareCanBeLimitedToSomePeople(t *testing.T) {
	addr, srv := serve(t)
	srv.AddUser("bob", "swordfish")
	if err := srv.Share("alices", newMemFS(true), fssmb.AllowUsers("alice")); err != nil {
		t.Fatal(err)
	}
	if err := srv.Share("common", newMemFS(true)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	alice, doneA := dial(t, addr, "alice", "hunter2")
	defer doneA()
	for _, name := range []string{"alices", "common"} {
		fs, err := alice.Mount(ctx, name)
		if err != nil {
			t.Fatalf("alice mounting %s: %v", name, err)
		}
		fs.Close(ctx)
	}

	bob, doneB := dial(t, addr, "bob", "swordfish")
	defer doneB()
	if fs, err := bob.Mount(ctx, "common"); err != nil {
		t.Errorf("bob mounting the share he is allowed on: %v", err)
	} else {
		fs.Close(ctx)
	}
	_, err := bob.Mount(ctx, "alices")
	if err == nil {
		t.Fatal("bob mounted a share he is not allowed on")
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Errorf("bob was refused with %v, want a permission error", err)
	}
}

// One share, two people, one of them a reader: they hold it at the same time
// and get different answers, which is the whole point of deciding this on the
// connection rather than on the share.
func TestAReaderAndAWriterHoldTheSameShare(t *testing.T) {
	mem := newMemFS(true)
	addr, srv := serve(t)
	srv.AddUser("bob", "swordfish")
	if err := srv.Share("shared", mem, fssmb.WriteUsers("alice")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	alice, doneA := dial(t, addr, "alice", "hunter2")
	defer doneA()
	awrite, err := alice.Mount(ctx, "shared")
	if err != nil {
		t.Fatal(err)
	}
	defer awrite.Close(ctx)

	bob, doneB := dial(t, addr, "bob", "swordfish")
	defer doneB()
	aread, err := bob.Mount(ctx, "shared")
	if err != nil {
		t.Fatalf("bob mounting a share he may read: %v", err)
	}
	defer aread.Close(ctx)

	if err := awrite.WriteFile(ctx, "note.txt", []byte("from alice")); err != nil {
		t.Fatalf("alice writing to a share she may write: %v", err)
	}
	// Bob reads what Alice wrote, on the mount he already had.
	if got, err := readAll(ctx, aread, "note.txt"); err != nil || string(got) != "from alice" {
		t.Errorf("bob read %q, %v", got, err)
	}
	if err := aread.WriteFile(ctx, "bob.txt", []byte("nope")); err == nil {
		t.Error("a reader wrote to the share")
	}
	if _, err := mem.ReadFile("/bob.txt"); !os.IsNotExist(err) {
		t.Error("the refused write reached the filesystem anyway")
	}
	// And removing is a write too.
	if err := aread.Remove(ctx, "note.txt"); err == nil {
		t.Error("a reader removed a file")
	}
	if _, err := mem.ReadFile("/note.txt"); err != nil {
		t.Errorf("the file a reader tried to remove is gone: %v", err)
	}
}
