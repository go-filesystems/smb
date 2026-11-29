# Changelog

## v0.21.0

- **Behaviour change: the in-house engine is the default** of `client.Dial` and
  of `smbc`. It is faster than go-smb2 v0.1.1 on all five measured cases
  (README table, v0.20.2). go-smb2 stays selectable for one release with
  `smbc --engine=go-smb2` or `client.Options{Engine: client.EngineGoSMB2}`,
  prints a deprecation notice, and is removed in the next minor release.
- `client.Engine`, `client.ParseEngine`, `Options.Engine`, `Options.Notify`,
  `smbc --engine`. Encryption required and the `--allow-unencrypted` warning
  are unchanged. The in-house engine takes NTLM only (a custom Authenticator
  needs go-smb2); `ErrEncryptionRequired` is now this module's, go-smb2's is
  returned by the go-smb2 engine.
- `ClientShare.StatfsAt(ctx, path)`: a missing path is an error, as with go-smb2.
- README: the in-house engine against go-smb2 v0.1.1, measured on 2026-11-29
  (six interleaved rounds, A/A control, pinned core): faster on large reads,
  `du` and small creates, slower on large writes and small reads.

## v0.20.2

- In-house client engine, three measured defects fixed (allocations first):
  - large read: response frames are recycled (`clResult.buf`, released by the
    caller) and a whole single reply is handed on without a copy, instead of a
    fresh frame per READ;
  - large write: `WriteFile` builds each request in place in a pooled buffer
    with room for the header (`roundTripFrame`), so the body is no longer
    copied twice, and keeps four 1 MiB writes in flight (it was one round
    trip at a time); size-class freelists keep every buffer up to 8 MiB;
  - small-file read: `ClientFile.Read` reads ahead (one READ of the remaining
    size, none for the end of the file) so `io.ReadAll`'s 512-byte reads no
    longer cost a round trip each, and `ReadAt` of one piece spawns no
    goroutine.
- Allocation-count tests against the in-repo server (a child process, so the
  client's heap is measured alone).

- Fix a data race in the SMB 3 encrypt path: bump go-filesystems/go-smb2 to
  v0.1.1, where a send abandoned by its context no longer lets the next send
  re-encode over a packet the writer goroutine is still writing (reported by
  `go test -race` in `session.encrypt`). The CI `race detector` job runs
  `go test -race ./...`, which includes the encryption tests.
