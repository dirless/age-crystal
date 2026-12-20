# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
vulnerability reporting instead: go to the **Security** tab of this repository
and choose **Report a vulnerability**. This opens a private advisory that only
the maintainers can see.

Useful details: the affected version or commit, a minimal reproduction (a
ciphertext, key, or spec that shows the problem), and the impact you expect.

Reports of the following kinds are especially welcome:

- Wrong plaintext, or plaintext released before authentication succeeds.
- Timing or other side channels in the X25519, ChaCha20-Poly1305, scrypt, or
  comparison code.
- Parser crashes or resource exhaustion on malformed input. `Age.decrypt` is
  meant to raise only `Age::Error`.
- Interoperability bugs with the Go `age` CLI that weaken security.

## Release integrity

Release tags matching `v*` are protected by repository rulesets: they cannot
be deleted or updated after creation, and only repository administrators can
create new ones. Releases produced by the release workflow attach a source
archive of the tagged commit (`age-crystal-vX.Y.Z.tar.gz`), its SHA-256
checksum, and a GitHub artifact attestation proving the archive came from the
release workflow at that commit. See the "Verifying releases" section of
`README.md` for `gh attestation verify` and `sha256sum` commands. Tag signing
with maintainer GPG or SSH keys is optional and can be checked with
`git verify-tag`.

## Supported versions

Fixes are made on the latest release only. Please update to the newest
version before reporting, and say which version you tested. Releases before
0.9.0 accept some malformed files and have resource-exhaustion problems that
0.9.0 fixes (see `CHANGELOG.md`), so upgrade from them.

## Scope

This shard implements the [age format](https://age-encryption.org/v1) with
hand-written primitives and no OpenSSL or other C libraries. It has not had an
independent security audit. Memory wiping (`Age::Secure.zeroize`) is best
effort, and callers who need hardened handling of long-lived secrets should
account for that.

Not considered vulnerabilities, because the format or the platform sets the
limit: no sender authentication, a plaintext prefix written before a corrupted
later chunk is found when streaming, scrypt cost up to the configured
`max_log_n`, plugin binaries that hang or misbehave (they run with the caller's
privileges), and secrets readable by someone who can already read the process's
memory.
