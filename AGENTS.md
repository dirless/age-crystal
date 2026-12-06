# AGENTS.md

Guidance for agents working in this repository.

## What this is

A pure Crystal implementation of the [age encryption format](https://age-encryption.org/v1). It is a **library shard, not a CLI**: there is no executable and no `main`. `Age.encrypt` / `Age.decrypt` take and return `Bytes`, and there are `IO` overloads that stream a whole file without buffering it.

Every cryptographic primitive is hand-written in Crystal: SHA-256, HMAC-SHA256, HKDF, ChaCha20-Poly1305, X25519, Bech32. Stdlib use is limited to `base64`, `io`, and `Random::Secure`. The README claim of "no OpenSSL, no external C libraries" is a hard project goal: do not swap a primitive for `OpenSSL::Digest` / `Digest::SHA256` to simplify code, even though it would work. Keys and ciphertext must stay interoperable with the Go `age` CLI, which is what the primitives are tested against.

## Commands

```sh
shards install                      # installs dev dependencies ameba and minitest into lib/
crystal spec                        # full suite (~2s, 136 tests, run by minitest)
crystal build --release -o /tmp/age-bench bench/bench.cr && /tmp/age-bench   # hot-path latency
crystal spec spec/interop_spec.cr   # single file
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
| `src/age/stream.cr` | STREAM chunking (64 KiB ChaCha20-Poly1305 chunks) over `IO`, with `Bytes` wrappers. |
| `src/age/chacha20poly1305.cr` | RFC 8439 AEAD: ChaCha20, Poly1305, AEAD framing. |
| `src/age/x25519.cr` | RFC 7748 Montgomery ladder over 5x51-bit limbs (branch free, heap free). |
| `src/age/hkdf.cr`, `hmac.cr`, `sha256.cr` | RFC 5869 / 2104 / FIPS 180-4, streaming. |
| `src/age/bech32.cr` | Bech32 for `age1...` and `AGE-SECRET-KEY-1...`. |
| `src/age/constant_time.cr` | `Age::ConstantTime.eq`, the only constant-time comparison. |
| `spec/age_spec.cr` | Round-trip, validation, key-handling, and streaming specs. |
| `spec/x25519_spec.cr`, `spec/chacha20poly1305_spec.cr`, `spec/sha256_spec.cr`, `spec/bech32_spec.cr`, `spec/format_spec.cr`, `spec/stream_spec.cr` | Primitive conformance specs against published RFC, NIST, and BIP vectors. |
| `spec/interop_spec.cr` + `spec/testdata/` | Recorded vectors from Go `age` v1.2.1, recorded vectors written by this shard, multi-recipient and ssh-stanza files, plus a live `age`-CLI check that skips when the binary is absent. |
| `spec/support/minitest_helper.cr` | Requires `minitest/autorun` and the shard. Lives under `spec/support/` because ameba's `Lint/SpecFilename` only ignores that directory. |

## Encrypt / decrypt flow

`Age.encrypt`:

1. Decode the recipient Bech32; require HRP `age` and a 32-byte key.
2. `file_key` = 16 random bytes; generate an ephemeral X25519 keypair.
3. `shared` = ECDH(ephemeral_priv, recipient_pub).
4. `wrap_key` = HKDF-SHA256(shared, salt = ephemeral_pub || recipient_pub, info = `"age-encryption.org/v1/X25519"`, 32).
5. Wrap `file_key` with ChaCha20-Poly1305 using an all-zero 12-byte nonce.
6. Write `Format.write_header([X25519 stanza], file_key)` to the output, then `Stream.encrypt(file_key, input, output)`.

`Age.decrypt`: decode the identity, `Format.read_header(io)` (which hands the accumulated bytes to `parse_header`), loop over stanzas until an `X25519` one with exactly one argument unwraps to a 16-byte file key (per-stanza failures are swallowed and the loop continues), verify the header MAC, then `Stream.decrypt(file_key, input, output)`.

The `Bytes` entry points are thin wrappers over `IO::Memory` around the same streaming code, so there is one path to keep correct. When the caller already holds both halves of a key pair, pass the `Keypair` to `decrypt` and it skips deriving the public key, which is one X25519 scalar multiplication.

Only single-recipient X25519 encryption exists: no scrypt/passphrase recipients, no SSH recipients, no plugin stanzas, no multi-recipient API. Decryption does tolerate extra stanzas. If you add an API, `src/age/age.cr` is the only place that needs to change; the primitives below it are format-agnostic.

## Format pitfalls (these are load-bearing)

- The header MAC covers everything written up to and including `---` with no trailing space. `Format.write_header` prints `"---"`, computes the MAC, then prints `" "` + base64 MAC. `Format.parse_header` reconstructs the same bytes as `lines[0...i].map { "#{l}\n" }.join + "---"`. Commit 95a8f77 exists precisely because a trailing space broke Go interop; changing either side alone silently breaks decryption of every newly written file.
- Stanza bodies are base64 in 48-byte (64-char) lines, and an extra blank line is mandatory when `body.size % 48 == 0`. `Format.split` therefore cannot be replaced with "first blank line ends the header" logic: it scans raw bytes for a line whose first 4 bytes are `"--- "`.
- Header parsing has three views: line-based on the String side (`#lines` inside `parse_header`), byte-based in `split`, and stream-based in `read_header`, which accumulates bytes up to the first line starting with `"--- "` (capped by `MAX_HEADER_SIZE`) and then calls `parse_header`. Keep the three consistent when touching `format.cr`; `spec/interop_spec.cr` is the regression test against real Go output.
- `Format.b64_encode` emits unpadded base64 (`Base64.strict_encode(...).rstrip("=")`); `b64_decode` relies on `Base64.decode` accepting unpadded input and wraps `Base64::Error` as `Age::Error`.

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
- `Age.keypair_from_secret` recovers a public key from an existing identity; `Age.keygen` always creates a new one. Both go through `SecretKey#public_key`.
- `Age.decrypt(bytes, identity : SecretKey)` derives the public key (one scalar multiplication) and delegates to the `Keypair` overload. Pass a cached `Keypair` when encrypting or decrypting many envelopes with the same identity; that is why the overload exists.
- `Keypair#to_s` prints the public key only. Never put the secret key in `to_s`/`inspect` output.

## Crypto implementation notes

- Primitive modules expose `def self.` functions and keep helpers `private def self.`. Buffer-taking overloads (`encrypt(key, nonce, plaintext, dst)`) exist for the streaming path and must not allocate; the allocating forms are thin wrappers over them. Follow that shape when adding a primitive.
- The one deliberate exception to the no-state rule is streaming state: `Age::SHA256::Context`, `Age::HMAC::Context`, and `Age::Poly1305::State` are classes holding a fixed-size buffer so a caller can feed data in pieces without copying it. They must stay allocation-free after construction, and the reusable ones (`SHA256::Context`, `HMAC::Context`) expose `#reset`.
- X25519 uses five 51-bit limbs in `StaticArray(UInt64, 5)` with `UInt128` products, wrapping `&+`/`&*` operators, a ref10 inversion chain, and a mask-XOR conditional swap. The ladder allocates nothing (one 32-byte `clamp` copy per call) and takes about 50 us per scalar multiplication, roughly 11x faster than the `BigInt` version it replaced. Any change must keep `spec/x25519_spec.cr` green (RFC 7748 5.2, 1000 iterations, 6.1, low-order points) AND still decrypt `spec/testdata/go_test.age`: round-trip specs pass with symmetric bugs.
- Do not reintroduce `BigInt` anywhere. Besides being an order of magnitude slower, its multiplication and modular reduction are data dependent, so the ladder would leak the scalar through timing.
- `X25519.shared_secret` rejects an all-zero result (low-order point). Swallowing or retrying that error is a security bug.
- Constant-time comparison lives in `Age::ConstantTime.eq` and nowhere else. Use it for every tag and MAC comparison, never `==` on secret-derived bytes.
- Poly1305 keeps a 5x26-bit limb accumulator in a streaming state (`update`/`final`), reads full 16-byte blocks straight out of the message with no per-block buffer, and folds the per-block `0x01` bit into limb 4. RFC 8439 AEAD framing (empty AAD, `ciphertext || pad16 || LE64(0) || LE64(ct_len)`) is fed to that state without copying the ciphertext.
- SHA-256 is a streaming context with a fixed 64-byte block buffer and a fixed padding tail, with no `IO::Memory` in the hash path. HMAC pushes the ipad and the caller's slice through two contexts, so hashing a 1 MB message copies nothing. Any edit to either must be validated against the vector specs, not round trips.

## Specs (minitest, not stdlib Spec)

- The suite runs on krikri's minitest fork, pinned in `shard.yml` as `weirdbricks/minitest.cr` tag `v1.8.2-weirdbricks.1` (lock: `1.8.2+git.commit.07ca8da`). Keep that pin in step with krikri; do not bump to upstream minitest, the fork carries krikri-specific additions.
- Files still end in `_spec.cr` and still use `describe` / `it`, so `crystal spec` discovers and runs them: the fork's `require "minitest/autorun"` registers its reporter at process exit and no `Spec.run` is needed. Do not add `require "spec"`, and do not move specs to `*_test.cr` under `test/` unless you also change the hook, CI, and README.
- Matchers are minitest's: `assert_equal expected, actual`, `refute_equal`, `assert`, `refute`, `assert_raises(Age::Error) do ... end`, `flunk` (which is `NoReturn`, so `flunk ... unless x` narrows `x`). There is no `.should`, no `expect_raises`, and no `fail`.
- `crystal spec` is the source of truth and needs no network and no Go toolchain. `spec/interop_spec.cr` has a live `age`-CLI group that calls `skip` when `Process.find_executable("age")` is nil, so CI stays green without the binary while a developer machine gets real writer-side coverage (commit 4b6dd95 removed an unconditional shell-out; the skip is what makes it safe to have again).
- Primitive specs pin published vectors instead of round trips: RFC 7748 5.2 / 5.2-iterated / 6.1 for X25519, RFC 8439 for the AEAD, RFC 4231 for HMAC, RFC 5869 for HKDF, FIPS 180-4 for SHA-256, and BIP-173 case and length rules plus the Go-generated key strings for Bech32. Run the vector spec first when touching a primitive; it is the only thing that catches a symmetric bug.
- `spec/testdata/` holds four recorded files, all decrypting to the same 42-byte plaintext (`PLAINTEXT` in the spec): `go_test.*` written by Go `age` v1.2.1, `crystal_test.*` written by this shard and verified with `age -d`, `multi_test.*` written by the CLI for two X25519 recipients and decrypted with the second identity so the first stanza must be skipped, and `ssh_test.age` with an ssh-ed25519 stanza before the X25519 one, decrypted with `crystal_test.key`. Key files are mode 600 and carry `# created:` / `# public key:` comment lines that the spec skips by filtering for the `AGE-SECRET-KEY-` prefix. Regenerating a key means re-encrypting its `.age` file too, and `crystal_test.*` must be re-verified with the CLI or it proves nothing.
- `flunk` and the other assertions only exist inside a test block. File-scope helpers use `|| raise` instead (see `read_identity` in `spec/interop_spec.cr`) and must stay clean under `--warnings all --error-on-warnings`.
- Style: bare `describe Age do` / `describe ".keygen"` nesting, lowercase `it "..."` descriptions, `assert_raises(Age::Error)` for failure paths. Add new failure cases to `describe "key validation"`.
- Minitest derives a method name from each `it` string, so two identical descriptions in one `describe` are a compile error; keep them distinct.

## Repo conventions

- Docs are plain Markdown with no em dashes (commit 3aca25f stripped them deliberately). Use commas, periods, or parentheses instead.
- `CLAUDE.md` is gitignored and exists only as a pointer containing `@AGENTS.md`. This file is the canonical instruction set; record new knowledge here.
- Version lives in `shard.yml`; releases are cut by pushing a `v*` tag (`.github/workflows/release.yml` runs the specs, then creates a GitHub release). CI (`.github/workflows/ci.yml`) runs lint + spec on `main`/`master` against Crystal `latest` and `nightly`. Keep the `shard.yml` version in sync with the tag.
- The README is the entire user-facing surface, documenting `keygen`, `keypair_from_secret`, `encrypt`, `decrypt`, `decrypt_string` (buffered and `IO` forms), `SecretKey#public_key`, and the three key types. Update it when the public API changes.
- Downstream consumer: `dirless-cli` generates keypairs during node enrollment and stores the secret key at `/etc/dirless/age.key`, so the public API and the `Age::Error` contract are depended on externally.
