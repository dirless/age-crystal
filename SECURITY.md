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

## Supported versions

Fixes are made on the latest release only. Please update to the newest
version before reporting, and say which version you tested.

## Scope

This shard implements the [age format](https://age-encryption.org/v1) with
hand-written primitives and no OpenSSL or other C libraries. It has not had an
independent security audit. Memory wiping (`Age::Secure.zeroize`) is best
effort, and callers who need hardened handling of long-lived secrets should
account for that.
