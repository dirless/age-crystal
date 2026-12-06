# AGENTS.md

Guidance for agents working in this repository.

## What this is

A pure Crystal implementation of the [age encryption format](https://age-encryption.org/v1). It is a **library shard, not a CLI**: there is no executable, no `main`, and no IO streaming API. `Age.encrypt` / `Age.decrypt` take and return `Bytes`.

Every cryptographic primitive is hand-written in Crystal: SHA-256, HMAC-SHA256, HKDF, ChaCha20-Poly1305, X25519, Bech32. Stdlib use is limited to `base64`, `big`, and `Random::Secure`. The README claim of "no OpenSSL, no external C libraries" is a hard project goal: do not swap a primitive for `OpenSSL::Digest` / `Digest::SHA256` to simplify code, even though it would work. Keys and ciphertext must stay interoperable with the Go `age` CLI, which is what the primitives are tested against.

## Commands

```sh
shards install                      # installs dev dependencies ameba and minitest into lib/
crystal spec                        # full suite (~2s, 21 tests, run by minitest)
crystal spec spec/interop_spec.cr   # single file
crystal build --no-codegen src/age-crystal.cr   # fast type check, no binary
crystal tool format --check         # CI lint step
ameba                               # CI lint step; see below for the shard-pinned binary
```

## Lint gate and pre-commit hook

`ameba` and `crystal tool format --check` must both be clean over the whole repo, no exceptions. Both are green as of this writing; do not commit around them. `ameba`'s `Lint/Formatting` rule runs the built-in formatter, which is why the two agree.

`.githooks/pre-commit` enforces this: it runs ameba over the repo and type-checks every `spec/*.cr` entry point with `--warnings all --error-on-warnings` (the shard has no binary entry point, so the specs are what pull in every source file). Commits that stage no `.cr`, `shard.yml`, `shard.lock`, or `.ameba.yml` skip the gate. Enable it once per clone:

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
| `src/age/format.cr` | age header serialisation/parsing plus the header/body split. |
| `src/age/stream.cr` | STREAM chunking (64 KiB ChaCha20-Poly1305 chunks). |
| `src/age/chacha20poly1305.cr` | RFC 8439 AEAD: ChaCha20, Poly1305, AEAD framing. |
| `src/age/x25519.cr` | RFC 7748 Montgomery ladder over `BigInt`. |
| `src/age/hkdf.cr`, `hmac.cr`, `sha256.cr` | RFC 5869 / 2104 / FIPS 180-4. |
| `src/age/bech32.cr` | Bech32 for `age1...` and `AGE-SECRET-KEY-1...`. |
| `spec/age_spec.cr` | Round-trip, validation, and failure-case specs. |
| `spec/interop_spec.cr` + `spec/testdata/` | Decrypts a ciphertext produced by Go `age` v1.2.1 with a recorded key. |
| `spec/support/minitest_helper.cr` | Requires `minitest/autorun` and the shard. Lives under `spec/support/` because ameba's `Lint/SpecFilename` only ignores that directory. |

## Encrypt / decrypt flow

`Age.encrypt`:

1. Decode the recipient Bech32; require HRP `age` and a 32-byte key.
2. `file_key` = 16 random bytes; generate an ephemeral X25519 keypair.
3. `shared` = ECDH(ephemeral_priv, recipient_pub).
4. `wrap_key` = HKDF-SHA256(shared, salt = ephemeral_pub || recipient_pub, info = `"age-encryption.org/v1/X25519"`, 32).
5. Wrap `file_key` with ChaCha20-Poly1305 using an all-zero 12-byte nonce.
6. `Format.write_header([X25519 stanza], file_key)`, then `Stream.encrypt(file_key, data)`, then concatenate.

`Age.decrypt`: decode the identity, derive `pub_bytes` from the secret, `Format.split` into header/body, `Format.parse_header`, loop over stanzas until an `X25519` one unwraps to a 16-byte file key (per-stanza failures are swallowed and the loop continues), verify the header MAC, then `Stream.decrypt`.

Only single-recipient X25519 encryption exists: no scrypt/passphrase recipients, no SSH recipients, no plugin stanzas, no multi-recipient API. Decryption does tolerate extra stanzas. If you add an API, `src/age/age.cr` is the only place that needs to change; the primitives below it are format-agnostic.

## Format pitfalls (these are load-bearing)

- The header MAC covers everything written up to and including `---` with no trailing space. `Format.write_header` prints `"---"`, computes the MAC, then prints `" "` + base64 MAC. `Format.parse_header` reconstructs the same bytes as `lines[0...i].map { "#{l}\n" }.join + "---"`. Commit 95a8f77 exists precisely because a trailing space broke Go interop; changing either side alone silently breaks decryption of every newly written file.
- Stanza bodies are base64 in 48-byte (64-char) lines, and an extra blank line is mandatory when `body.size % 48 == 0`. `Format.split` therefore cannot be replaced with "first blank line ends the header" logic: it scans raw bytes for a line whose first 4 bytes are `"--- "`.
- Header parsing is line-based on the String side (`#lines`) and byte-based on the split side. Keep both views consistent when touching `format.cr`; `spec/interop_spec.cr` is the regression test against real Go output.
- `Format.b64_encode` emits unpadded base64 (`Base64.strict_encode(...).rstrip("=")`); `b64_decode` relies on `Base64.decode` accepting unpadded input and wraps `Base64::Error` as `Age::Error`.

## STREAM pitfalls

- Payload = 16-byte random nonce || chunks. `stream_key` = HKDF-SHA256(file_key, that nonce, `"payload"`, 32).
- Chunk nonce is 12 bytes: 11-byte big-endian counter || last flag (`0x01` on the final chunk). Counter bytes 0-2 are implicitly zero.
- Decrypt infers the last chunk from `remaining <= CHUNK_SIZE + TAG_SIZE` rather than a length header, so a truncated final chunk fails authentication instead of being accepted.
- Empty plaintext still produces one chunk (zero-length + 16-byte tag); do not special-case it away.
- Everything is buffered in memory (`IO::Memory`), so memory use is a multiple of the plaintext size. There is no incremental/IO API to fall back on.

## Key-handling pitfalls

- HRPs include the trailing separator as part of the name: `age` for public keys and `age-secret-key-` for secret keys (`Bech32.encode("age-secret-key-", ...)` then `.upcase`). `Age.decrypt` compares against `"age-secret-key-"` exactly.
- `Bech32.decode` lowercases its input before splitting on `rindex('1')`, which is only safe because the charset `qpzry9x8gf2tvdw0s3jn54khce6mua7l` contains no `1`. Do not add a charset containing `1`, and do not simplify the separator search to `index('1')`.
- `Age::PublicKey` / `Age::SecretKey` validate only the prefix at construction; length, checksum, and HRP are checked later inside `encrypt` / `decrypt` / `keypair_from_secret`. Specs depend on that split (`Age::PublicKey.new("age1")` constructs fine and fails only on use), so do not move full validation into the initialisers without updating `spec/age_spec.cr`.
- `Age.keypair_from_secret` recovers a public key from an existing identity; `Age.keygen` always creates a new one.

## Crypto implementation notes

- Primitive modules expose `def self.` functions and keep helpers `private def self.`. No state, no instances, no buffer reuse. Follow that shape when adding a primitive.
- X25519 uses `BigInt` field arithmetic with a straightforward Montgomery ladder. Correct but slow; the 1 MB round-trip spec is dominated by the two scalar multiplications (whole suite still ~2s). Do not treat X25519 as hot code, and do not casually rewrite it into limb arithmetic, since the BigInt version is what the interop test pins.
- `X25519.shared_secret` rejects an all-zero result (low-order point). Swallowing or retrying that error is a security bug.
- Constant-time comparison is duplicated (`Age.constant_time_eq`, `ChaCha20Poly1305.constant_time_eq`). Prefer them over `==` for tags and MACs; do not unify them into a public helper without reason.
- Poly1305 uses the 5x26-bit limb representation with the per-block `0x01` bit and RFC 8439 AEAD framing (empty AAD, `ciphertext || pad16 || LE64(0) || LE64(ct_len)`). Any edit here must be validated against the interop vector, not just round-trip specs: round-trip specs pass with symmetric bugs.

## Specs (minitest, not stdlib Spec)

- The suite runs on krikri's minitest fork, pinned in `shard.yml` as `weirdbricks/minitest.cr` tag `v1.8.2-weirdbricks.1` (lock: `1.8.2+git.commit.07ca8da`). Keep that pin in step with krikri; do not bump to upstream minitest, the fork carries krikri-specific additions.
- Files still end in `_spec.cr` and still use `describe` / `it`, so `crystal spec` discovers and runs them: the fork's `require "minitest/autorun"` registers its reporter at process exit and no `Spec.run` is needed. Do not add `require "spec"`, and do not move specs to `*_test.cr` under `test/` unless you also change the hook, CI, and README.
- Matchers are minitest's: `assert_equal expected, actual`, `refute_equal`, `assert`, `refute`, `assert_raises(Age::Error) do ... end`, `flunk` (which is `NoReturn`, so `flunk ... unless x` narrows `x`). There is no `.should`, no `expect_raises`, and no `fail`.
- `crystal spec` is the source of truth and needs no network, no Go toolchain, and no `age` binary. Do not reintroduce specs that shell out to `age` (commit 4b6dd95 removed exactly that because CI lacked it).
- `spec/testdata/go_test.age` was encrypted by Go `age` v1.2.1 with the identity in `go_test.key` (mode 600; it holds `# created:` / `# public key:` comment lines that the spec skips by filtering for the `AGE-SECRET-KEY-` prefix). Regenerating the key requires re-encrypting the `.age` file too, or the interop test fails.
- Style: bare `describe Age do` / `describe ".keygen"` nesting, lowercase `it "..."` descriptions, `assert_raises(Age::Error)` for failure paths. Add new failure cases to `describe "key validation"`.
- Minitest derives a method name from each `it` string, so two identical descriptions in one `describe` are a compile error; keep them distinct.

## Repo conventions

- Docs are plain Markdown with no em dashes (commit 3aca25f stripped them deliberately). Use commas, periods, or parentheses instead.
- `CLAUDE.md` is gitignored and exists only as a pointer containing `@AGENTS.md`. This file is the canonical instruction set; record new knowledge here.
- Version lives in `shard.yml`; releases are cut by pushing a `v*` tag (`.github/workflows/release.yml` runs the specs, then creates a GitHub release). CI (`.github/workflows/ci.yml`) runs lint + spec on `main`/`master` against Crystal `latest` and `nightly`. Keep the `shard.yml` version in sync with the tag.
- The README is the entire user-facing surface, documenting only `keygen`, `keypair_from_secret`, `encrypt`, `decrypt`, `decrypt_string`, and the three key types. Update it when the public API changes.
- Downstream consumer: `dirless-cli` generates keypairs during node enrollment and stores the secret key at `/etc/dirless/age.key`, so the public API and the `Age::Error` contract are depended on externally.
