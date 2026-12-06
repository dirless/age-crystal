# Next steps

This file tracked the work the 0.5.0 release left out. All five items are now
implemented in 0.6.0; what follows records how each landed and which smaller
pieces are still deliberate follow-ups.

## 1. SSH decryption: done

- `src/age/sha512.cr` is a streaming FIPS 180-4 SHA-512 (`Age::SHA512::Context`,
  same shape as `sha256.cr`, pinned against the published vectors including the
  1,000,000-byte one behind `AGE_SLOW_TESTS`).
- `SSH.parse_private_key` reads the `openssh-key-v1` container and
  `Age::SSH::Identity` reverses the wrap for both `ssh-ed25519` (scalar is
  `clamp(SHA-512(seed)[0, 32])`) and `ssh-rsa` (`RSA.oaep_decrypt` with the
  private exponent). Proven both ways against `age` 1.2.1 and `ssh-keygen`.
- Still open: bcrypt_pbkdf, so passphrase-protected private keys are rejected
  (the parser accepts only `cipher "none"` / `KDF "none"`). The RSA CRT
  parameters are parsed past but not used; decryption is a plain square and
  multiply with `d`, which is slower but simpler and correct.

## 2. Plugin protocol: done

- `src/age/plugin.cr` drives a plugin binary through `recipient-v1` and
  `identity-v1`, exposing `Age::Plugin::Recipient` and `Age::Plugin::Identity`.
- The framing is the age header stanza text format (`-> type args` plus a
  base64 body), not bincode. The earlier note in this file was wrong; the
  protocol reuses the stanza parser upstream, and this implementation follows
  the Go source.
- `Recipient#wrap_all` exists so one plugin reply can carry several stanzas, and
  `Age.encrypt` writes all of them.
- Still open: interactive messages (`msg`, `request-secret`, `request-public`,
  `confirm`) are refused, so passphrase-protected and touch-confirmation plugin
  identities cannot be driven unattended; the `labels` extension is not
  requested; there is no per-process timeout, so a plugin that ignores EOF
  blocks in `Process#wait`.

## 3. Other recipient types: done

- `p256tag` (`src/age/p256tag.cr`) is HPKE base mode with DHKEM(P-256,
  HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, validated against the RFC
  9180 A.5 vectors for keys, `enc`, key schedule and exports.
- `mlkem768x25519` (`src/age/mlkem768x25519.cr`) is the X-Wing hybrid: ML-KEM-768
  and X25519 combined, the 1216-byte encapsulation key and 1120-byte ciphertext
  from the age spec. ML-KEM-768 passes all 1000 blocks of the NIST KAT file, and
  the age spec's example identity derives its published `age1pq...` recipient
  exactly.
- A file cannot be encrypted to both a post-quantum and a classical recipient:
  `Recipient#postquantum?` and the check in `Age.encrypt` mirror upstream's
  `postquantum` label rule.
- Still open: the `p256tagv2` / `mlkem768p256tagv2` labels that upstream Go main
  now writes (the published v1.1.0 spec still documents the v1 forms, which is
  what this shard implements), and `mlkem768p256tag`, the hybrid tagged type,
  which needs the MLKEM768-P256 KEM. p256tag identities are this shard's own
  encoding (`AGE-SECRET-KEY-TAG-1...`), because the spec defines only the
  recipient side of the tagged types and leaves identities to plugins.

## 4. Constant-time and zeroization: done

- `Age::Secure.zeroize` now writes through the LLVM volatile `memset` intrinsic
  instead of a store loop, so dead-store elimination cannot remove the wipe.
  `.github/workflows/nightly.yml` greps the optimized IR for the volatile call
  so the guarantee cannot silently regress.
- Constant-time audit: the header MAC and AEAD tag comparisons were already the
  only secret-derived ones, and they use `Age::ConstantTime.eq`. The remaining
  `==` calls compare lengths, stanza types, HRPs and public keys, which are
  public or format-fixed. That rule is now written down in `constant_time.cr`.
- The scrypt cap stays at 22, the Go CLI's default ceiling. Measured on this
  shard: 2^18 about 0.5 s and 256 MiB, 2^19 1.1 s and 512 MiB, 2^20 2.4 s and
  1 GiB, so the cap is roughly 10 s and 4 GiB of memory. A caller with a tighter
  budget passes a smaller `max_log_n`.
- Still open, and not fixable from Crystal: register and stack spills, `String`
  bodies, and runtime-owned buffers are outside the reach of any wipe.

## 5. Cleanup and coverage: done

- `Format.split` is kept as the documented helper for callers that already hold
  the whole file; the library decrypts through `Format.read_header(IO)`, and a
  comment says so at the definition.
- `.github/workflows/nightly.yml` is the home of the slow checks:
  `AGE_SLOW_TESTS=1 crystal spec`, a 20,000-input fuzz run, the volatile-memset
  IR assertion, and the bench budget gate.
- `bench/bench.cr` gained opt-in thresholds: `AGE_BENCH_MAX_US` takes
  `label=microseconds` pairs and exits non-zero on an overrun, so a stable runner
  can enforce regressions without making the default run flaky.
- Still open: there is no coverage-guided (libFuzzer-style) harness. The corpus
  is seeded and reproducible, which is what makes a failure debuggable, but it
  does not explore branches the way a coverage-guided fuzzer would.
