# Next steps

Work that the 0.5.0 release left out, or deliberately kept out of the default test
run. Each item notes why it matters and where the change would land.

## 1. SSH decryption

Encrypting to ssh-ed25519 and ssh-rsa recipients works (`src/age/ssh.cr`); decrypting
a file addressed to an SSH key does not, so `Age.decrypt` still walks past those
stanzas. The format side is already implemented, the gap is the key side:

- An OpenSSH ed25519 private key stores a 32-byte seed, and the X25519 scalar is
  `clamp(SHA-512(seed)[0, 32])`. SHA-512 is not in the shard, so it has to come
  first (`src/age/sha512.cr`, same streaming shape as `sha256.cr`, pinned against
  FIPS 180-4 vectors).
- The private key container is `openssh-key-v1`: magic, cipher name, KDF name, KDF
  options, key count, public blob, private blob. Unencrypted keys can be parsed with
  the existing `SSH.read_string` / `SSH.read_bytes` helpers; bcrypt-pbkdf for
  passphrase protected keys is a larger separate piece.
- `Age::SSH::Identity < Identity` then mirrors `wrap_ed25519`: tag check, ECDH, the
  same `HKDF(ikm = empty, salt = ssh wire key)` tweak, the same salt of
  `ephemeral || converted key`. ssh-rsa additionally needs an OAEP decode and a
  private-exponent modexp in `src/age/rsa.cr`.

## 2. Plugin protocol

`Age::StanzaRecipient` accepts a finished stanza, which is enough to write a header
for a plugin recipient when the caller speaks to the plugin itself. What is missing
is the client side of `age-plugin`: the recipient and identity stanza exchange over
stdin/stdout, the bincode framing, and the identity-v1 handshake. That belongs in
`src/age/plugin.cr`; once it exists, `StanzaRecipient` becomes an implementation
detail rather than the public escape hatch.

## 3. Other recipient types

- `p256tag` and `mlkem768x25519` need HPKE with P-256 and ML-KEM-768, both large
  additions, and the hybrid one also needs the post-quantum KEM.
- `ssh-rsa` is deprecated upstream and kept for compatibility only. Do not add more
  RSA surface than the minimum needed for interop.

## 4. Constant-time and zeroization guarantees

- `Age::Secure.zeroize` is best effort: Crystal has no volatile store, so an
  optimizer that sees a dead buffer may drop the writes. A compiler-level
  `volatile_set` style primitive would make it enforceable.
- The primitives avoid data-dependent branches and heap use, but nothing stops the
  allocator or the compiler from reordering work around them, and `Bytes`
  comparisons outside `Age::ConstantTime.eq` are still timing-sensitive. Documenting
  that per call site, or reducing the raw comparisons further, is the remaining work.
- `ScryptIdentity` caps the work factor at `DEFAULT_MAX_LOG_N` (22). Revisit the cap
  when the scrypt core gets faster; it is a policy number, not a format constant.

## 5. Cleanup and coverage gaps

- `Format.split` is public and tested but unused by the library, which streams
  through `Format.read_header` and `Armor.detect`. It is documented as the helper for
  callers that already hold the whole file; either keep that contract or delete it.
- No fuzzing in CI. `spec/fuzz_spec.cr` runs a small reproducible corpus per default
  (`AGE_FUZZ_ITERATIONS` raises it) and asserts only `Age::Error` escapes. A longer
  run, or a libFuzzer style harness, would need its own CI job.
- `bench/bench.cr` reports latency and throughput only. Threshold-based regression
  checks would need a stable machine, so it stays a manual tool.
- The slow checks (RFC 7748 1,000,000 iterations, the logN 18 passphrase fixture) run
  behind `AGE_SLOW_TESTS=1`. CI should run them on a schedule rather than per push.
