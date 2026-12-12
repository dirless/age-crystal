# AGENTS.md

Guidance for agents working in this repository.

## What this is

A pure Crystal implementation of the [age encryption format](https://age-encryption.org/v1). It is a **library shard, not a CLI**: there is no executable and no `main`. `Age.encrypt` / `Age.decrypt` take and return `Bytes`, and there are `IO` overloads that stream a whole file without buffering it.

Every cryptographic primitive is hand-written in Crystal: SHA-256, HMAC-SHA256, HKDF, ChaCha20-Poly1305, X25519, Bech32, scrypt, and the RSA modexp used by ssh-rsa. Stdlib use is limited to `base64`, `io`, and `Random::Secure`; there is no `BigInt` anywhere (libgmp is a C library). The README claim of "no OpenSSL, no external C libraries" is a hard project goal: do not swap a primitive for `OpenSSL::Digest` / `Digest::SHA256` to simplify code, even though it would work. Keys and ciphertext must stay interoperable with the Go `age` CLI, which is what the primitives are tested against.

## Commands

```sh
shards install                      # installs dev dependencies ameba and minitest into lib/
crystal spec                        # full suite (~11s, run by minitest)
AGE_SLOW_TESTS=1 crystal spec --release   # RFC 7748 1M vector, SHA-512 1M-byte vector, logN 18 fixture; debug takes tens of minutes
AGE_FUZZ_ITERATIONS=20000 crystal spec spec/fuzz_spec.cr   # long fuzz corpus (nightly job)
crystal build --release -o /tmp/age-bench bench/bench.cr && /tmp/age-bench   # hot-path latency
AGE_BENCH_MAX_US="X25519 scalarmult=80;encrypt 1 MiB=4000" /tmp/age-bench    # opt-in regression gate
crystal spec spec/interop_spec.cr   # single file
AGE_REQUIRE_CLI=1 crystal spec spec/interop_spec.cr spec/armor_spec.cr spec/integration_spec.cr spec/ssh_spec.cr spec/mlkem768x25519_spec.cr   # live-CLI specs, fail instead of skip (needs age >= 1.3.0 on PATH)
crystal build --no-codegen src/age-crystal.cr   # fast type check, no binary
crystal tool format --check         # CI lint step
ameba                               # CI lint step; see below for the shard-pinned binary
```

## Lint gate and pre-commit hook

`ameba` and `crystal tool format --check` must both be clean over the whole repo, no exceptions. Both are green as of this writing; do not commit around them. `ameba`'s `Lint/Formatting` rule runs the built-in formatter, which is why the two agree.

`.githooks/pre-commit` enforces this: it runs ameba over the repo and type-checks every `spec/*.cr` and `bench/*.cr` entry point with `--warnings all --error-on-warnings` (the shard has no binary entry point, so those are what pull in every source file). CI runs the same type check as a step of the lint job, because the hook is not installed there. Commits that stage no `.cr`, `shard.yml`, `shard.lock`, or `.ameba.yml` skip the gate. Enable it once per clone:

```sh
git config core.hooksPath .githooks
```

Two things to know about it: it inspects the working tree, not the staged snapshot, so unrelated unstaged work can block a commit and a post-staging fix must be re-staged; and `shards install` only installs ameba's source at `lib/ameba/bin/ameba.cr`, so the hook builds `lib/ameba/bin/ameba` itself on first run and reuses it after. CI runs the same lint via `crystal run lib/ameba/bin/ameba.cr`.

`.ameba.yml` disables exactly one rule, `Naming/BlockParameterName`, because single-letter block params (`|t|`, `|c|`, `|s|`, `|l|`) are how the crypto loops name their indices (see the comment in the file). Every other ameba finding was fixed in the source rather than excluded, so a new finding is always a real one: fix it, do not add per-file exclusions.

`shard.lock` pins both dev dependencies (ameba 1.7.0 and `minitest` at krikri's fork commit). Commit lock changes only when you mean to move a pin; a plain `shards install` with an unrelated shard.yml edit can still rewrite it.

## Layout

| Path | Contents |
|------|----------|
| `src/age-crystal.cr` | Only `require "./age/age"`. Shard entrypoint (`require "age-crystal"`). |
| `src/age/age.cr` | Public API and the encrypt/decrypt orchestration. Requires all siblings in dependency order. |
| `src/age/keys.cr` | `PublicKey`, `SecretKey`, `Keypair` structs (string wrappers). |
| `src/age/format.cr` | age header serialisation/parsing, the header/body byte split, and `read_header(IO)` for streaming decrypt. |
| `src/age/recipients.cr` | `Recipient` / `Identity` abstractions plus the X25519, scrypt and raw-stanza implementations. |
| `src/age/armor.cr` | ASCII armor: `encode`, `detect`, streaming `Reader` and `Writer`. |
| `src/age/ssh.cr` | ssh-ed25519 (Edwards to Montgomery conversion + tweaked ECDH) and ssh-rsa (OAEP) recipients, both directions, plus `openssh-key-v1` private key parsing. |
| `src/age/rsa.cr` | Pure Crystal RSAES-OAEP: SHA-256 MGF1 and UInt32-limb Montgomery modexp, no BigInt. |
| `src/age/scrypt.cr` | RFC 7914 scrypt and the age passphrase key derivation. |
| `src/age/secure.cr` | `Age::Secure.zeroize`, the volatile-memset secret wipe. |
| `src/age/stream.cr` | STREAM chunking (64 KiB ChaCha20-Poly1305 chunks) over `IO`, with `Bytes` wrappers. |
| `src/age/chacha20poly1305.cr` | RFC 8439 AEAD: ChaCha20, Poly1305, AEAD framing. |
| `src/age/x25519.cr` | RFC 7748 Montgomery ladder over 5x51-bit limbs (branch free, heap free). |
| `src/age/hkdf.cr`, `hmac.cr`, `sha256.cr`, `sha512.cr` | RFC 5869 / 2104 and FIPS 180-4 SHA-256 and SHA-512, streaming. |
| `src/age/bech32.cr` | Bech32 for `age1...` and `AGE-SECRET-KEY-1...`. |
| `src/age/constant_time.cr` | `Age::ConstantTime.eq`, the only constant-time comparison. |
| `src/age/plugin.cr` | Client side of the `age-plugin` protocol: stanza-text framing, `recipient-v1` and `identity-v1` state machines, `Plugin::Recipient` and `Plugin::Identity`. |
| `src/age/sha3.cr` | FIPS 202 Keccak: one shared sponge with SHA3-256, SHA3-512, SHAKE128 and SHAKE256 contexts. |
| `src/age/mlkem.cr` | FIPS 203 ML-KEM-768: K-PKE, NTT, sampling, encode/decode, compress, encapsulate and decapsulate. |
| `src/age/p256.cr` | NIST P-256 field and point arithmetic, scalar multiplication, compression, ECDH. |
| `src/age/hpke.cr` | RFC 9180 base mode, with `P256Suite` (DHKEM(P-256)) and `XWingSuite` (MLKEM768-X25519). |
| `src/age/p256tag.cr` | `p256tag` recipient and identity: HPKE to a P-256 hardware key, tagged with a truncated recipient hash. |
| `src/age/p256tagv2.cr` | `p256tagv2` recipient and identity (what age v1.4.0 writes for `age1tag1...`), plus the shared `TagV2` stanza-shape and tag helpers. The identity also accepts legacy `p256tag` stanzas. |
| `src/age/mlkem768p256tagv2.cr` | `mlkem768p256tagv2` recipient and identity (`age1tagpq1...`), the hybrid post-quantum tagged type; the identity also accepts legacy `mlkem768p256tag`. |
| `src/age/mlkem768x25519.cr` | `mlkem768x25519` (X-Wing) recipient and identity, the post-quantum type. |
| `spec/age_spec.cr` | Round-trip, validation, key-handling, and streaming specs. |
| `spec/recipients_spec.cr`, `spec/scrypt_spec.cr`, `spec/rsa_spec.cr`, `spec/ssh_spec.cr`, `spec/armor_spec.cr`, `spec/integration_spec.cr` | Recipient/identity, scrypt, RSA-OAEP, SSH, armor, and public-API integration specs. |
| `spec/fuzz_spec.cr` | Randomized `Age.decrypt` corpus asserting only `Age::Error` escapes. |
| `spec/plugin_spec.cr`, `spec/secure_spec.cr`, `spec/constant_time_spec.cr` | Plugin framing and state machines (stub plugin, literal fixtures), volatile-wipe behaviour, and constant-time comparison. |
| `spec/sha3_spec.cr`, `spec/mlkem_spec.cr`, `spec/p256_spec.cr`, `spec/hpke_spec.cr`, `spec/p256tag_spec.cr`, `spec/p256tagv2_spec.cr`, `spec/mlkem768p256tagv2_spec.cr`, `spec/mlkem768x25519_spec.cr`, `spec/xwing_spec.cr` | FIPS 202 digests, the NIST ML-KEM-768 KAT file, RFC 9180 A.5 P-256 vectors, and the recipient types (including the age spec's example identity and recipient), plus the X-Wing draft known-answer vectors. |
| `spec/mlkem_cctv_spec.cr` + `spec/testdata/mlkem768_*.txt` | C2SP CCTV ML-KEM-768 vectors (commit b88c4b2, CC0 1.0): unlucky SampleNTT encaps/decaps, strcmp decaps, 780 modulus-check keys that `encapsulate` must reject, and Go's accumulated final-FIPS-203 hashes. |
| `.github/workflows/nightly.yml` | The slow checks: `AGE_SLOW_TESTS`, a 20,000-input fuzz run, the volatile-memset IR assertion, and opt-in bench budgets. |
| `spec/x25519_spec.cr`, `spec/chacha20poly1305_spec.cr`, `spec/sha256_spec.cr`, `spec/sha512_spec.cr`, `spec/bech32_spec.cr`, `spec/format_spec.cr`, `spec/stream_spec.cr` | Primitive conformance specs against published RFC, NIST, and BIP vectors. |
| `spec/interop_spec.cr` + `spec/testdata/` | Recorded vectors from Go `age` v1.2.1, recorded vectors written by this shard, multi-recipient and ssh-stanza files, plus a live `age`-CLI check that skips when the binary is absent. |
| `spec/support/minitest_helper.cr` | Requires `minitest/autorun` and the shard. Lives under `spec/support/` because ameba's `Lint/SpecFilename` only ignores that directory. |

## Encrypt / decrypt flow

`Age.encrypt` (every overload funnels into `encrypt_unarmored`):

1. Turn the arguments into an `Array(Recipient)` (`X25519Recipient`, `ScryptRecipient`, `SSH::Recipient`, `Plugin::Recipient`, `P256TagRecipient`, `P256TagV2Recipient`, `MLKEM768X25519Recipient`, `MLKEM768P256TagV2Recipient`, or a caller-supplied `StanzaRecipient`). Reject an empty list, reject an scrypt recipient mixed with any other recipient, because the age spec allows an scrypt stanza only as the sole stanza of a header, and reject a post-quantum recipient mixed with a classical one, because that would downgrade the file to the classical recipient.
2. `file_key` = 16 random bytes.
3. `stanzas = recipients.flat_map(&.wrap_all(file_key))`. `Recipient#wrap` produces one stanza and `wrap_all` defaults to `[wrap(file_key)]`; only a plugin recipient overrides it, because one plugin reply can carry several stanzas for the same file key. Each wrap is type-specific: the X25519 stanza is ECDH plus HKDF over salt `ephemeral || recipient` and an all-zero-nonce AEAD; the scrypt stanza is `scrypt(passphrase, "age-encryption.org/v1/scrypt" || salt, 2^logN, r = 8, p = 1, 32)` and the same AEAD; the ssh stanzas live in `ssh.cr`, the plugin ones in `plugin.cr`.
4. Write `Format.write_header(stanzas, file_key)` to the output, then `Stream.encrypt(file_key, input, output)`.
5. `Secure.zeroize(file_key)` in an `ensure`. Each wrap and unwrap wipes its own derived key material the same way.

With `armor: true` the output is wrapped in `Armor::Writer` before the header and payload are written, so base64 happens on the way out and the constant-memory property survives.

`Age.decrypt` (every overload funnels into `decrypt(IO, IO, Identity)`):

1. `Armor.detect(io)` returns the stream unchanged for binary input, and an `Armor::Reader` for armored input. Detection scans at most a bounded amount of leading text, and stops immediately at the `age-encryption.org/` version line so a binary payload is never buffered ahead of the decision.
2. `Format.read_header(io)` parses the stanzas and the MAC; the bytes after the footer stay in `io` for the payload.
3. `identity.unwrap(stanzas)` returns the 16-byte file key or nil. `X25519Identity` skips stanzas of other types and treats a structurally invalid X25519 stanza as a hard error, but swallows an AEAD failure (wrong recipient) so a later stanza can still match. `ScryptIdentity` enforces "scrypt is the only stanza", caps the work factor at `DEFAULT_MAX_LOG_N`, and lets the AEAD failure surface, which means a wrong passphrase.
4. Verify the header MAC with `ConstantTime.eq`, then `Stream.decrypt(file_key, input, output)`. Nothing reaches the output before the MAC check, and the file key is wiped in an `ensure`.

The `Bytes` entry points are thin wrappers over `IO::Memory` around the same streaming code, so there is one path to keep correct. When the caller already holds both halves of a key pair, pass the `Keypair` to `decrypt` and it skips deriving the public key, which is one X25519 scalar multiplication.

Adding a recipient type means adding a `Recipient`/`Identity` pair in `src/age/recipients.cr` or a sibling like `ssh.cr`, `p256tag.cr`, or `mlkem768x25519.cr`; `src/age/age.cr` only deals in those abstractions, so a new pair needs a `require` there and nothing else.

## Format pitfalls (these are load-bearing)

- The header MAC covers everything written up to and including `---` with no trailing space. `Format.write_header` prints `"---"`, computes the MAC, then prints `" "` + base64 MAC. `Format.parse_header` reconstructs the same bytes as `lines[0...i].map { "#{l}\n" }.join + "---"`. Commit 95a8f77 exists precisely because a trailing space broke Go interop; changing either side alone silently breaks decryption of every newly written file.
- Stanza bodies are base64 in 48-byte (64-char) lines, and an extra blank line is mandatory when `body.size % 48 == 0`. `Format.split` therefore cannot be replaced with "first blank line ends the header" logic: it scans raw bytes for a line whose first 4 bytes are `"--- "`. It is now a public helper for callers that already hold the whole file; the library itself decrypts through `read_header(IO)`, so do not wire `split` back into the hot path.
- Header parsing has three views: line-based on the String side (`#lines` inside `parse_header`), byte-based in `split`, and stream-based in `read_header`, which accumulates bytes up to the first line starting with `"--- "` (capped by `MAX_HEADER_SIZE`) and then calls `parse_header`. Keep the three consistent when touching `format.cr`; `spec/interop_spec.cr` is the regression test against real Go output.
- `Format.b64_encode` emits unpadded base64 (`Base64.strict_encode(...).rstrip("=")`). `Format.b64_decode` is the strict age-format decoder (Go's `RawStdEncoding.Strict()`): it decodes with the stdlib and then re-encodes with `b64_encode` and compares, so padding, whitespace, a length of 1 mod 4 and non-zero unused trailing bits all raise `Age::Error` ("non-canonical encoding"). Use it for the header MAC, stanza bodies and every stanza argument. SSH key files (authorized_keys lines, OpenSSH private key PEM bodies) are padded base64 and go through `Format.b64_decode_padded`, which is the lenient stdlib decode wrapped for `Age::Error`; never use that one on age data. The plugin framing has its own strict decoder.

## Recipient pitfalls

- The X25519 wrap key is HKDF-SHA256 over salt `ephemeral share || recipient`, and the identity recomputes it with its own public key in the second half. Both directions call `X25519Wrap.key` so they cannot drift; do not inline the derivation on one side only.
- An scrypt stanza must be the only stanza in the header. `ScryptRecipient#scrypt?` lets the writer enforce that, and `ScryptIdentity#unwrap` rejects a shared header outright. Both checks are mandatory: password-based encryption has an implicit authentication expectation that mixing would break.
- `ScryptIdentity` takes `log_n` from the stanza, which is attacker controlled. The `DEFAULT_MAX_LOG_N` cap is what stops a hostile header from requesting a multi-gigabyte scrypt run; do not remove it or make it unbounded.
- Passphrase bytes are kept in one slice for the lifetime of the recipient or identity. Nothing normalises the passphrase (the age spec does not ask for NFC), so two visually identical strings with different UTF-8 bytes are different passphrases.
- ssh-ed25519 stanzas are not plain X25519: the shared secret is multiplied again by a tweak derived from the ssh public key (`HKDF-SHA256(ikm = empty, salt = ssh wire key, info = "age-encryption.org/v1/ssh-ed25519")`), and the HKDF salt for the wrap key uses the converted Montgomery key, not the ssh wire key. The tag is `SHA256(ssh wire key)[0, 4]` in unpadded base64. Both details are load-bearing for `age` CLI interop.
- The Ed25519 to X25519 conversion is `u = (1 + y) / (1 - y) mod p` over the compressed y coordinate with the sign bit masked. `X25519.montgomery_from_ed25519` does it with the ladder's own field arithmetic; use that rather than a second implementation.
- ssh-rsa is deprecated upstream and kept for compatibility, in both directions. `Age::RSA` implements OAEP with SHA-256 and a UInt32-limb Montgomery modexp, because the project forbids `BigInt`/libgmp. Decryption uses the CRT parameters in the key blob when they check out against the modulus (the primes multiply back to n, and iqmp is q^-1 mod p), and falls back to the plain private exponent when they do not. Exporters disagree about iqmp and sometimes swap the primes, so a hint that does not validate costs speed, never correctness.
- SSH decryption derives the ed25519 identity scalar as `clamp(SHA-512(seed)[0, 32])` (`src/age/sha512.cr`), converts the public key with `X25519.montgomery_from_ed25519`, and reverses `wrap_ed25519` step for step: same tweak, same salt of `ephemeral || converted key`. The stanza tag is compared through `ConstantTime.eq` on the raw 4 bytes, and a non-matching tag is a quiet skip, like another recipient's X25519 stanza.
- `SSH.parse_private_key` accepts only `cipher "none"` and `KDF "none"`, so passphrase-protected keys raise `Age::Error`. bcrypt_pbkdf is the missing piece; do not "support" those keys by ignoring the cipher name.
- An ssh-ed25519 stanza whose tag matches but whose AEAD fails is swallowed so a later stanza can match; an ssh-rsa OAEP failure surfaces, because the tag already identified the key. `Age.decrypt` with `Age::SSH::Identity` therefore no longer skips ssh stanzas, and `spec/testdata/ssh_test.age` is exercised for the skip path by the X25519 identity instead.
- `StanzaRecipient` is a passthrough: it returns the stanza handed to it and ignores the file key beyond a size check. Never claim it wraps anything on the caller's behalf.

## Post-quantum and tagged recipients

- `mlkem768x25519` is X-Wing: the identity is 32 bytes, expanded with `SHAKE256(seed, 96)` into the ML-KEM-768 seed pair and an X25519 scalar, and the recipient is the 1216-byte `ek || pk_X` concatenation. The shared secret is the X-Wing combiner over `ss_M || ss_X || ct_X || pk_X` with its fixed label, not a plain hash of the two secrets. Do not "simplify" the combiner.
- `p256tag` is HPKE base mode with DHKEM(P-256, HKDF-SHA256) and a 4-byte tag derived as `HKDF-Extract(salt = "age-encryption.org/p256tag", ikm = enc || SHA-256(compressed recipient)[0, 4])[0, 4]`, compared with `ConstantTime.eq` before any AEAD work. The tag is the reason this type is linkable, which is the price of checking a stanza against a hardware key without touching it.
- `HPKE::XWingSuite::PrivateKey` is the expanded X-Wing key (ML-KEM decapsulation key, X25519 scalar and public key, 1216-byte encapsulation key), built once from the seed so `decap`/`open` skip ML-KEM key generation. It copies what it needs (never the caller's seed), returns a dup from `#public_key`, hides secrets in `inspect`, and `#wipe` is idempotent and makes later `decap` calls raise `Age::Error`. The seed overloads of `decap`/`open`/`public_key` build one and wipe it in `ensure`, so there is one decap path. `MLKEM768X25519Identity` builds its key lazily, once.
- `XWingSuite` (`public_key`, `encap`, `decap`, `seal`, `open`, `PrivateKey`) raises only `Age::Error` on hostile input: wrong sizes for the seed, recipient, enc, `ephemeral_private` and `mlkem_message`, an unreduced ML-KEM coefficient, a wiped key, and a low-order X25519 point in either the recipient or the enc. A garbage ML-KEM half does not raise (FIPS 203 implicit rejection returns a pseudorandom secret; `open` then fails by AEAD). The all-zero X25519 rejection is a deliberate divergence: the X-Wing draft specifies no such check, so an implementation that follows it literally returns a secret where this raises. Do not swallow it. `spec/xwing_spec.cr` "hostile input" pins all of this, including a seeded random loop.
- Both types must validate stanza shape before decrypting: exact argument count, canonical (unpadded) base64 (`Format.b64_decode` is strict and enforces it), `enc` of 65 bytes (p256tag) or 1120 bytes (mlkem768x25519), and a body of exactly 32 bytes, to blunt partitioning oracle attacks. The specs require these rejections.
- The tagged recipient types have no identity encoding in the spec: it "only defines the recipient encodings" and expects identities to live in plugins. `Age::P256TagIdentity` (`AGE-SECRET-KEY-TAG-1...`, a 32-byte P-256 scalar) is therefore this shard's own convention and is not portable to other implementations. `mlkem768x25519` identities are spec-defined (`AGE-SECRET-KEY-PQ-1...`).
- Post-quantum recipients must not be mixed with classical ones: `Recipient#postquantum?` is true only for `MLKEM768X25519Recipient` and `MLKEM768P256TagV2Recipient`, and `Age.encrypt` refuses a mixed list. Upstream enforces the same rule through its `postquantum` recipient label; decryption of a mixed header written elsewhere still works, because the identity simply skips stanzas that are not its own.
- `Age::Bech32.decode` takes an optional `max_length` and the PQ types pass `nil`: BIP-173 caps a string at 90 characters, but the age spec drops that limit for key encodings, and an `age1pq` recipient is 1959 characters. Keep a single bech32 implementation; do not add a second decoder for long keys.
- `p256tagv2` and `mlkem768p256tagv2` are what age v1.4.0 writes for `age1tag1...` / `age1tagpq1...` (C2SP/C2SP#402, an open spec PR as of December 2026 that age v1.4.0 already implements); the recipient encodings did not change, and v1 `p256tag` is "legacy: MUST NOT be produced, identities SHOULD accept". So `P256TagV2Recipient` / `MLKEM768P256TagV2Recipient` only write v2, and `P256TagV2Identity` / `MLKEM768P256TagV2Identity` accept both v2 and legacy stanzas for the same key. The v1 `P256TagRecipient` / `P256TagIdentity` classes are kept unchanged (v1 only) for compatibility. The v2 differences: `info` and tag salt are `age-encryption.org/p256tagv2` / `age-encryption.org/mlkem768p256tagv2`, and the tag is `HKDF-Extract(salt = label, ikm = enc || SHA-256(recipient))[0, 4]` over the full 32-byte hash of the whole recipient encoding (33-byte compressed point; 1249-byte hybrid), so tags no longer link files by brute force. The legacy hybrid tag hashes only `recipient[1184:]` truncated to 4 bytes. `TagV2.parse` / `TagV2.tag` in `p256tagv2.cr` are shared by both v2 types; keep stanza shape rules (`enc` 65 or 1153 bytes, 4-byte tag, 32-byte body) and the tag-before-KEM `ConstantTime.eq` check there.
- `HPKE::MLKEM768P256Suite` is MLKEM768-P256 (HPKE KEM id `0x0050`, draft-ietf-hpke-pq-03 as implemented by filippo.io/hpke v0.4.0, which age v1.4.0 uses): seed 32 bytes, `SHAKE256(seed)` stream gives the 64-byte ML-KEM `d || z` and then 32-byte P-256 scalar candidates (the first in `[1, n-1]` wins); `pk = ek || P-256 uncompressed` (1249), `enc = ct_M || P-256 ephemeral uncompressed` (1153); the shared secret is `SHA3-256(ss_M || ss_T || ct_T || pk_T || "MLKEM768-P256")` with `ss_T` the ECDH x coordinate and no DHKEM extract-and-expand, then the usual HPKE key schedule with suite id `HPKE || 0x0050 || 0x0001 || 0x0003`. `spec/mlkem768p256tagv2_spec.cr` pins this through the age-plugin-tagtest recipient (DeriveKeyPair from seed `age-plugin-tagtest`) and the spec's example tag; do not change the combiner or the seed expansion without those staying green.
- Identity encodings for the tagged types are this shard's own and not portable (the spec defines recipients only): `AGE-SECRET-KEY-TAG-1...` (32-byte P-256 scalar, shared by v1 and v2) and `AGE-SECRET-KEY-TAGPQ-1...` (32-byte MLKEM768-P256 seed, expanded as above). Neither is read by the age CLI, so there is no shard-to-CLI interop test for these types; the CLI-to-shard direction is tested live. `Age.encrypt(PublicKey)` still dispatches only `age1` and `age1pq1`: tagged recipients are used through the `Recipient` classes.

## Plugin pitfalls

- The `age-plugin` wire protocol is **not** bincode, whatever older notes in this repo said. Every message is a `-> <type> <args...>` line followed by an unpadded base64 body in 64-column lines, terminated by a line shorter than 64 columns (possibly empty), which is exactly the header stanza format reused from `internal/format`. `Age::Plugin::Framing` implements it; do not replace it with a binary framing.
- `Plugin::Recipient#wrap` raises when the plugin returns zero or more than one stanza, because `Recipient#wrap` can carry only one. `#wrap_all` returns every stanza in plugin order, and `Age.encrypt` calls `wrap_all`, so multi-stanza plugins do work through the public API; use `wrap_all` directly if you are assembling a header yourself.
- The client drives `recipient-v1` and `identity-v1` with the mandatory `grease-<hex>` no-op, answers `ok` or `unsupported` per message, and rejects duplicate file keys. Interactive messages (`msg`, `request-secret`, `request-public`, `confirm`) are answered `fail` and then raise, because nothing in this shard can prompt; that is why passphrase-protected plugin identities do not work unattended.
- The `extension-labels` / `labels` extension is not requested, and an unsolicited `labels` stanza is answered `unsupported`.
- Process handling: argv arrays only, never a shell string; stderr is drained on a fiber into a bounded buffer so a chatty plugin cannot block; nonzero or signalled exits become `Age::Error` with the stderr tail. Only error paths guarantee termination (close stdin, kill, reap); a plugin that ignores EOF and never exits blocks in `Process#wait`, because Crystal offers no portable per-process timeout.
- Plugin identity strings use the upper-case `AGE-PLUGIN-<NAME>-1...` HRP. `Bech32.encode` computes the checksum over the lower-case HRP and upper-cases the result, so passing an upper-case HRP is safe; computing a checksum over an upper-case HRP produces strings the Go decoders reject.

## Armor pitfalls

- Armor is RFC 7468 style PEM: `-----BEGIN AGE ENCRYPTED FILE-----`, base64 **with** `=` padding wrapped at 64 columns, `-----END AGE ENCRYPTED FILE-----`, unlike the unpadded base64 inside the header.
- `Armor::Writer` buffers 48 input bytes, which is exactly one 64-character line, so a chunk boundary never needs mid-stream padding. `finish` (also called by `close`) flushes the trailing partial line and the END marker; closing does not close the caller's stream.
- `Armor::Reader` decodes one body line at a time and never reads past the END line. It tolerates text pasted before the marker (bounded by `MAX_SKIPPED`) but rejects body lines wider than 64 characters.
- `Armor.detect` must not buffer a binary age file: it stops as soon as it sees the `age-encryption.org/` version line. Without that early stop the 3 MB streaming specs fail with "too much leading text" and large binary payloads get read into memory before the format decision.

## Zeroization

- `Age::Secure.zeroize` overwrites buffers that held secrets (file key, wrap keys, ECDH secrets, scrypt's B buffer, OAEP blocks). It goes through the LLVM volatile `memset` intrinsic (`Intrinsics.memset(..., true)`), not a store loop, so the optimizer cannot delete the wipe; `.github/workflows/nightly.yml` greps the optimized IR for the volatile call to keep that true. Do not "simplify" it back to `ptr[i] = 0`: that is exactly the form dead-store elimination removes.
- What the wipe cannot reach, and no amount of care here fixes: values the compiler kept in registers or spilled to the stack, `String` bodies and other runtime buffers, and anything the GC owns that was never wiped. See the comment in `src/age/secure.cr` for the full list.
- Call it in an `ensure`, never only after the last use, or an exception path leaves the secret in place. Do not zeroize a slice that is still owned by a caller or by a struct field; wipe only locals the method created.
- `Age::ConstantTime.eq` is the only timing-safe comparison. Every secret-derived comparison (header MAC, AEAD tag) already uses it; the remaining raw `==` calls compare lengths, stanza type strings, HRPs, and public key encodings, which are public or format-fixed. A new tag or MAC check must use `eq`; do not add a secret-derived `==`.
- The scrypt work-factor cap (`DEFAULT_MAX_LOG_N = 22`) matches the Go CLI's default ceiling and is a policy number, not a format constant. Measured on this shard's release build: 2^18 is about 0.5 s and 256 MiB, 2^20 about 2.4 s and 1 GiB, so the cap is roughly 10 s and 4 GiB. Callers with a tighter memory budget pass a smaller `max_log_n`; do not raise the constant without measuring both time and memory.

## STREAM pitfalls

- Payload = 16-byte random nonce || chunks. `stream_key` = HKDF-SHA256(file_key, that nonce, `"payload"`, 32).
- Chunk nonce is 12 bytes: 11-byte big-endian counter || last flag (`0x01` on the final chunk). Counter bytes 0-2 are implicitly zero.
- Decrypt infers the last chunk from `remaining <= CHUNK_SIZE + TAG_SIZE` rather than a length header, so a truncated final chunk fails authentication instead of being accepted.
- Empty plaintext still produces one chunk (zero-length + 16-byte tag); do not special-case it away.
- `Stream.encrypt` / `Stream.decrypt` work one chunk at a time over `IO` with three reusable buffers (plaintext, sealed chunk, chunk nonce), so peak memory is about 128 KiB whatever the payload size. Do not reintroduce a whole-payload copy; the `Bytes` wrappers exist only for callers that already hold the whole payload.
- `read_up_to` loops until the buffer is full or the stream reports EOF, so a short read always means end of stream. That is what makes a truncated final chunk fail authentication instead of decrypting.

## Key-handling pitfalls

- HRPs include the trailing separator as part of the name: `age` for public keys and `age-secret-key-` for secret keys (`Bech32.encode("age-secret-key-", ...)` then `.upcase`). `Age.decrypt` compares against `"age-secret-key-"` exactly.
- `Bech32.decode` lowercases its input before splitting on `rindex('1')`, which is only safe because the charset `qpzry9x8gf2tvdw0s3jn54khce6mua7l` contains no `1`. Do not add a charset containing `1`, and do not simplify the separator search to `index('1')`.
- `Age::PublicKey` / `Age::SecretKey` validate only the prefix at construction; length, checksum, and HRP are checked later inside `encrypt` / `decrypt` / `keypair_from_secret`. Specs depend on that split (`Age::PublicKey.new("age1")` constructs fine and fails only on use), so do not move full validation into the initialisers without updating `spec/age_spec.cr`.
- `Age.keygen_pq` returns a `Keypair` of an `age1pq1...` `PublicKey` and an `AGE-SECRET-KEY-PQ-1...` `SecretKey`. `SecretKey` accepts both prefixes at construction (`#post_quantum?`), and `Age.encrypt` / `Age.decrypt` pick `MLKEM768X25519Recipient` / `MLKEM768X25519Identity` or the X25519 types through `recipient_for` / `identity_for` in `age.cr`, so X25519 behaviour is unchanged. `SecretKey#public_key` for a PQ key runs a full ML-KEM-768 expansion, so pass the `Keypair`. Mixing PQ and classical `PublicKey`s still raises through the `postquantum?` rule.
- `Age.keypair_from_secret` recovers a public key from an existing identity; `Age.keygen` always creates a new one. Both go through `SecretKey#public_key`.
- `Age.decrypt(bytes, identity : SecretKey)` derives the public key (one scalar multiplication) and delegates to the `Keypair` overload. Pass a cached `Keypair` when encrypting or decrypting many envelopes with the same identity; that is why the overload exists.
- `Keypair#to_s` prints the public key only. Never put the secret key in `to_s`/`inspect` output.

## Crypto implementation notes

- Primitive modules expose `def self.` functions and keep helpers `private def self.`. Buffer-taking overloads (`encrypt(key, nonce, plaintext, dst)`) exist for the streaming path and must not allocate; the allocating forms are thin wrappers over them. Follow that shape when adding a primitive.
- The one deliberate exception to the no-state rule is streaming state: `Age::SHA256::Context`, `Age::HMAC::Context`, and `Age::Poly1305::State` are classes holding a fixed-size buffer so a caller can feed data in pieces without copying it. They must stay allocation-free after construction, and the reusable ones (`SHA256::Context`, `HMAC::Context`) expose `#reset`.
- X25519 uses five 51-bit limbs in `StaticArray(UInt64, 5)` with `UInt128` products, wrapping `&+`/`&*` operators, a ref10 inversion chain, and a mask-XOR conditional swap. The ladder allocates nothing (the clamped scalar lives in a `StaticArray`) and takes about 43 us per scalar multiplication, roughly 11x faster than the `BigInt` version it replaced. Any change must keep `spec/x25519_spec.cr` green (RFC 7748 5.2, 1000 iterations, 6.1, low-order points) AND still decrypt `spec/testdata/go_test.age`: round-trip specs pass with symmetric bugs.
- Do not reintroduce `BigInt` anywhere. Besides being an order of magnitude slower, its multiplication and modular reduction are data dependent, so the ladder would leak the scalar through timing. It also links libgmp, which breaks the no-C-libraries goal; `src/age/rsa.cr` shows the limb-based alternative for the one place that genuinely needs a bignum. RSA decrypts with a constant-time 4-bit fixed window over the full modulus width, reading the table through a mask, so the multiplication count does not follow the bits of `d`; only the public exponent keeps the plain square and multiply.
- `X25519.shared_secret` rejects an all-zero result (low-order point). Swallowing or retrying that error is a security bug.
- A `Bytes` carries no alignment guarantee, so a 64-bit lane load out of one is either assembled from bytes or guarded by an `address & 7` check. A bare `Pointer(UInt64)` load from a slice that starts mid-word is undefined and must not be reintroduced.
- Constant-time comparison lives in `Age::ConstantTime.eq` and nowhere else. Use it for every tag and MAC comparison, never `==` on secret-derived bytes.
- Poly1305 keeps a 5x26-bit limb accumulator in a streaming state (`update`/`final`), reads full 16-byte blocks straight out of the message with no per-block buffer, and folds the per-block `0x01` bit into limb 4. RFC 8439 AEAD framing (empty AAD, `ciphertext || pad16 || LE64(0) || LE64(ct_len)`) is fed to that state without copying the ciphertext.
- SHA-256 is a streaming context with a fixed 64-byte block buffer and a fixed padding tail, with no `IO::Memory` in the hash path. HMAC compresses the ipad and opad once at construction and `reset` restores the two saved chaining values, so re-keying costs no recompression; hashing a 1 MB message still copies nothing. Any edit to either must be validated against the vector specs, not round trips.
- SHA-512 mirrors SHA-256 (128-byte block, 80 rounds) and exists for one reason: an ed25519 private key's X25519 scalar is `clamp(SHA-512(seed)[0, 32])`.
- SHA-3 and SHAKE share one Keccak sponge; the four contexts differ only in rate, domain-separation byte, and output length. The modules are spelled `SHA3256` and `SHA3512` because ameba's `Naming/TypeNames` rejects underscores, not because the names are preferred.
- ML-KEM-768 and P-256 are limb arithmetic, never `BigInt`. P-256 uses the complete addition formulas with constant-time 4-bit fixed windows for both the variable-base and the base-point multiplication: every window scans all 16 table entries through a mask, so no table index depends on the scalar, and the base-point comb is built once behind a mutex. Inversion is a fixed-exponent square and multiply, which may skip a multiply on a zero bit of the published exponent constants but never branches on the base. `spec/mlkem_spec.cr` pins the NIST KAT and `spec/p256_spec.cr` pins RFC 9180 A.5; both must stay green after any arithmetic change, because self-consistent round trips hide symmetric bugs.
- HPKE accepts only empty AAD, because `Age::ChaCha20Poly1305` implements the RFC 8439 framing for empty associated data. `Context#seal/open` raise on non-empty AAD instead of computing a wrong tag; age only ever passes `""`, but that is why RFC 9180 A.5's encryption vectors (which use `aad = "Count-0"`) are not pinned.

## Specs (minitest, not stdlib Spec)

- The suite runs on krikri's minitest fork, pinned in `shard.yml` as `weirdbricks/minitest.cr` tag `v1.8.2-weirdbricks.1` (lock: `1.8.2+git.commit.07ca8da`). Keep that pin in step with krikri; do not bump to upstream minitest, the fork carries krikri-specific additions.
- Files still end in `_spec.cr` and still use `describe` / `it`, so `crystal spec` discovers and runs them: the fork's `require "minitest/autorun"` registers its reporter at process exit and no `Spec.run` is needed. Do not add `require "spec"`, and do not move specs to `*_test.cr` under `test/` unless you also change the hook, CI, and README.
- Matchers are minitest's: `assert_equal expected, actual`, `refute_equal`, `assert`, `refute`, `assert_raises(Age::Error) do ... end`, `flunk` (which is `NoReturn`, so `flunk ... unless x` narrows `x`). There is no `.should`, no `expect_raises`, and no `fail`.
- `crystal spec` is the source of truth and needs no network and no Go toolchain. `spec/interop_spec.cr` has a live `age`-CLI group that calls `skip` when `Process.find_executable("age")` is nil, so CI stays green without the binary while a developer machine gets real writer-side coverage (commit 4b6dd95 removed an unconditional shell-out; the skip is what makes it safe to have again). Every live-CLI skip site (missing `age` or `ssh-keygen`, or an `age` without mlkem768x25519 support) goes through `skip_cli` in `spec/support/minitest_helper.cr`: it skips by default, but with `AGE_REQUIRE_CLI=1` it calls `flunk`, so the CI `interop` job can never pass on skips. Use `skip_cli`, not `skip`, for any new test that needs an external CLI. `p256tag_spec.cr` also uses it for a missing CLI, but its "does not write v1 p256tag stanzas" skip stays a plain `skip`: its probe checks that the CLI really emits a `-> p256tag ` stanza, which only age v1.3.x does (v1.2.1 predates the type, v1.4.0 writes `p256tagv2`), so it is not in the CI `interop` job. `p256tagv2_spec.cr` and `mlkem768p256tagv2_spec.cr` are in that job: their live tests probe for the `-> p256tagv2 ` / `-> mlkem768p256tagv2 ` stanza with `skip_cli`, so age v1.4.0 is required there. None of the tagged types has a shard-to-CLI test, because the CLI cannot read this shard's `AGE-SECRET-KEY-TAG-1` / `AGE-SECRET-KEY-TAGPQ-1` identities.
- Primitive specs pin published vectors instead of round trips: RFC 7748 5.2 / 5.2-iterated / 6.1 for X25519, RFC 8439 for the AEAD, RFC 4231 for HMAC, RFC 5869 for HKDF, FIPS 180-4 for SHA-256 and SHA-512, FIPS 202 for SHA-3 and SHAKE, the NIST `kat_MLKEM_768.rsp` file for ML-KEM-768, RFC 9180 A.5 for P-256 and the HPKE key schedule, and BIP-173 case and length rules plus the Go-generated key strings for Bech32. The PQ recipient specs also pin the age spec's example identity and the recipient it must derive. Run the vector spec first when touching a primitive; it is the only thing that catches a symmetric bug.
- `spec/testdata/` holds eight age-interop files in five recorded sets (plus the ML-KEM vector files and the legacy tagged fixtures described below). `go_test.*`, `crystal_test.*`, `multi_test.*` and `ssh_test.age` all decrypt to the same 42-byte plaintext (`PLAINTEXT` in `spec/interop_spec.cr`): `go_test.*` was written by Go `age` v1.2.1, `crystal_test.*` by this shard and verified with `age -d`, `multi_test.*` by the CLI for two X25519 recipients and decrypted with the second identity so the first stanza must be skipped, and `ssh_test.age` has an ssh-ed25519 stanza before the X25519 one. `passphrase_test.age` is an armored scrypt file written by `age -p` with passphrase `age-crystal-test` (constant `PASSPHRASE` in `spec/integration_spec.cr`, work factor 18, so it is behind `AGE_SLOW_TESTS`); regenerating it needs a pty because `age -p` prompts on the terminal. Key files are mode 600 and carry `# created:` / `# public key:` comment lines that the spec skips by filtering for the `AGE-SECRET-KEY-` prefix. Regenerating a key means re-encrypting its `.age` file too, and `crystal_test.*` must be re-verified with the CLI or it proves nothing.
- `spec/testdata/legacy_p256tag.*` and `legacy_mlkem768p256tag.*` were written by age v1.3.0, the last release that emits the legacy `p256tag` / `mlkem768p256tag` stanzas, to the shard-only tagged identities in the `.key` files; the v2 identities must keep decrypting them. CI pins age v1.4.0, which writes only v2, so these fixtures are the only legacy coverage.
- `spec/testdata/mlkem768_*.txt` are CCTV files: `unlucky` and `strcmp` are verbatim; `modulus` is a lossless compaction of `modulus/ML-KEM-768.txt.gz` (a base key, then `index value` edits, verified line for line against the original). CCTV's accumulated hashes and the keygen half of the unlucky vector are deliberately not pinned: CCTV targets the FIPS 203 draft, where K-PKE.KeyGen uses `G(d)` instead of the final `G(d || k)`; do not "fix" `k_pke_keygen` to match CCTV. The accumulated check pins Go's final-FIPS-203 `TestAccumulated` hashes instead (100 tests by default, 10,000 behind `AGE_SLOW_TESTS`).
- Four checks are gated on `ENV["AGE_SLOW_TESTS"]`: the RFC 7748 1,000,000-iteration X25519 vector, the FIPS 180-4 1,000,000-byte SHA-512 vector, the logN 18 passphrase fixture, and the 10,000-test ML-KEM-768 accumulated hash. They cost seconds in a release build and tens of minutes in debug, so the nightly job runs them with `--release`; they must pass before a release.
- `spec/fuzz_spec.cr` uses a fixed seed so a failure is reproducible; `AGE_FUZZ_ITERATIONS` raises the corpus size. It asserts that only `Age::Error` escapes, which is the contract every new parser branch has to keep.
- `spec/ssh_spec.cr` and the ssh cases in `spec/integration_spec.cr` shell out to `ssh-keygen` to make a throwaway key and then to `age -d` to prove the stanza really interops; both skip when the binaries are absent.
- `flunk` and the other assertions only exist inside a test block. File-scope helpers use `|| raise` instead (see `read_identity` in `spec/interop_spec.cr`) and must stay clean under `--warnings all --error-on-warnings`.
- Style: bare `describe Age do` / `describe ".keygen"` nesting, lowercase `it "..."` descriptions, `assert_raises(Age::Error)` for failure paths. Add new failure cases to `describe "key validation"`.
- Minitest derives a method name from each `it` string, so two identical descriptions in one `describe` are a compile error; keep them distinct.

## Repo conventions

- Docs are plain Markdown with no em dashes (commit 3aca25f stripped them deliberately). Use commas, periods, or parentheses instead.
- `CLAUDE.md` is gitignored and exists only as a pointer containing `@AGENTS.md`. This file is the canonical instruction set; record new knowledge here.
- Version lives in `shard.yml`; releases are cut by pushing a `v*` tag (`.github/workflows/release.yml` runs the specs, then creates a GitHub release). CI (`.github/workflows/ci.yml`) runs lint + spec on `main`/`master` against Crystal `latest` and `nightly`, plus an `interop` job that installs the pinned upstream `age` release (v1.4.0, the latest stable with native `age1pq` support, first added in v1.3.0) from its linux-amd64 tarball, verifies a SHA-256 hard-coded in the workflow, and runs the live-CLI specs with `AGE_REQUIRE_CLI=1`. Bumping `AGE_VERSION` means recomputing `AGE_SHA256` from the downloaded asset. `spec/p256tag_spec.cr` is excluded from that job because age v1.4.0 writes `p256tagv2` stanzas, which this shard does not implement, so its live test would only skip; the passphrase fixture stays behind `AGE_SLOW_TESTS`. Keep the `shard.yml` version in sync with the tag.
- `.github/workflows/nightly.yml` holds what is too slow or too machine-dependent for per-push CI: `AGE_SLOW_TESTS=1 crystal spec --release`, a 20,000-input fuzz run (debug on purpose, so bounds and overflow checks are live), the volatile-memset IR check for `Secure.zeroize`, and (only when the repository variable `AGE_BENCH_MAX_US` is set) the bench budget gate. Run the same four locally before a release.
- The README is the entire user-facing surface, documenting `keygen`, `keypair_from_secret`, `encrypt`, `decrypt`, `decrypt_string` (buffered and `IO` forms), `SecretKey#public_key`, and the three key types. Update it when the public API changes.
- Downstream consumer: `dirless-cli` generates keypairs during node enrollment and stores the secret key at `/etc/dirless/age.key`, so the public API and the `Age::Error` contract are depended on externally.
