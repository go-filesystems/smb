# Changelog

## v0.22.2

- **Server-side copy, review findings.**
  - A SourceOffset or TargetOffset plus its length that leaves a signed 64-bit
    position is STATUS_INVALID_PARAMETER, as for WRITE; it used to be summed
    into a negative size and answered with success.
  - A chunk list shorter than its ChunkCount, and a copy on or from a pipe, are
    answered with the limits (3.3.5.15.6) instead of a bare error.
  - The payload bounds of IOCTL and WRITE no longer add offset and length, which
    wraps on 32-bit builds.
- Tests: AES-128-CCM known answers (Wycheproof, 11-byte nonce, 16-byte tag), a
  directory and an append-only target for copy, an explicit panic in the
  in-flight test (a nil dereference aborts under qemu ppc64le). The coverage
  CI step keeps its test output.

## v0.22.1

- **Server-side copy now follows MS-SMB2 3.3.5.15.6 where it did not.**
  - A zero-length chunk, and an input shorter than SRV_COPYCHUNK_COPY, are
    refused with STATUS_INVALID_PARAMETER and the limits (256, 1 MiB, 16 MiB)
    in the output, as an over-limit request already was.
  - A MaxOutputResponse below 12 is STATUS_INVALID_PARAMETER.
  - The handles' access is checked: STATUS_ACCESS_DENIED when the source was
    not opened with FILE_READ_DATA, the target with FILE_WRITE_DATA or
    FILE_APPEND_DATA, or (FSCTL_SRV_COPYCHUNK only) the target with
    FILE_READ_DATA. Generic and MAXIMUM_ALLOWED access are expanded.
- Tests: the end-to-end coverage lost with go-smb2 is back, without a public
  API (a test-only client seam offers one lower dialect): 2.1, 3.0 and 3.0.2
  through NEGOTIATE, SESSION_SETUP, TREE_CONNECT, CREATE, WRITE, READ, CLOSE
  with every message checked against signing and AES-128-CCM keys derived in
  the test from the specification; VALIDATE_NEGOTIATE_INFO valid and
  tampered; FSCTL_SRV_COPYCHUNK limits and refusals; NetrShareEnum over
  IPC$ srvsvc (issues #94, #95).

## v0.22.0

- **Breaking: the go-smb2 engine is removed**, as announced in v0.21.0. The
  in-house engine is the only one; the module no longer depends on
  `github.com/go-filesystems/go-smb2` (gokrb5 stays, for `client/krb`).
  - Library: delete `Options.Engine = client.EngineGoSMB2` (the constant,
    `DeprecationNotice` and the go-smb2 session type are gone). `Engine`,
    `EngineOwn`, `Options.Engine` and `ParseEngine` remain;
    `ParseEngine("go-smb2")` returns an error saying the engine was removed.
    `Options.Notify` remains and is deprecated (nothing is announced any more).
  - CLI: drop `--engine=go-smb2`; it now exits non-zero with the same message.
    `--engine` itself stays (default `own`).
  - `client.Initiator` is now an alias of `smb.GSSInitiator`. `NTLM.Initiator`
    returns an error: NTLM is driven by the engine from its `Credentials`.
- Tests that used go-smb2 as a foreign client now use the in-house client where
  they still prove a server property. The in-house client speaks 3.1.1 only,
  so the end-to-end 2.1, 3.0 and 3.0.2 cases of those tests are covered by the
  server-side tests only. The go-smb2 copychunk and share-enumeration tests, and
  the two benchmarks that measured go-smb2, are deleted.
- A CREATE with FILE_DELETE_ON_CLOSE on a connection that may not write is now
  refused with STATUS_ACCESS_DENIED instead of being accepted and not carried
  out.
- README: the timing tables are kept, labelled historical (go-smb2 v0.1.1).

## v0.21.1

- **Kerberos on the in-house engine.** SPNEGO is now multi-leg and driven by
  any `client.Initiator` (mechListMIC handled, session key from the initiator;
  NTLM unchanged). New package `client/krb`: an `Authenticator` from a ccache,
  a keytab or a gokrb5 client, SPN `cifs/<host>`; the core module takes no
  Kerberos dependency. Fuzz targets and corpus for the new parsing.
- Tested against the in-repo server, go-authn/kdc v0.13.0, and Samba 4.22.11
  with MIT krb5 KDC 1.21.3 (`interop/`, `SMB_INTEROP=1`, docker): signed,
  encrypted, and a wrong server key refused.
- go-smb2 is still deprecated and still removed in v0.22.0; it is no longer
  needed for Kerberos or a custom Authenticator.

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
