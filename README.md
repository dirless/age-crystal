# age-crystal

Pure Crystal implementation of the [age encryption format](https://age-encryption.org/v1).

## Why

age is a simple, modern file encryption format. This shard implements it directly in
Crystal with pure Crystal cryptographic primitives: no OpenSSL, no external C libraries.

The format is interoperable: keys and ciphertext produced by this shard work with the
`age` CLI and any other conforming age implementation.

## Requirements

- Crystal >= 1.20.0

## Installation

Add to your `shard.yml`:

```yaml
dependencies:
  age-crystal:
    github: dirless/age-crystal
    version: ~> 0.9.1
```

Run `shards install`.

## Verifying releases

Release tags (`v*`) are protected by repository rulesets: once created, a tag
cannot be deleted or updated, and only repository administrators can create
new release tags. Every release created by the release workflow attaches:

- `age-crystal-vX.Y.Z.tar.gz`, a `git archive` of the tagged commit with a
  top-level `age-crystal-vX.Y.Z/` directory.
- `age-crystal-vX.Y.Z.tar.gz.sha256`, its SHA-256 checksum in `sha256sum` format.
- A GitHub artifact attestation (SLSA build provenance) for the archive.

Download and verify them with a GitHub CLI that includes `gh attestation`:

```sh
gh release download vX.Y.Z --repo dirless/age-crystal \
  --pattern 'age-crystal-vX.Y.Z.tar.gz*'
sha256sum -c age-crystal-vX.Y.Z.tar.gz.sha256
gh attestation verify age-crystal-vX.Y.Z.tar.gz \
  --repo dirless/age-crystal \
  --signer-workflow dirless/age-crystal/.github/workflows/release.yml
```

The attestation is Sigstore-signed by GitHub Actions and binds the archive
digest to this repository and the release workflow at the tagged commit. You
can also fetch the tag and inspect the commit directly with
`git fetch origin tag vX.Y.Z`.

Maintainers may additionally sign tags with their own GPG or SSH keys
(`git tag -s vX.Y.Z`). When a tag carries a signature, `git verify-tag vX.Y.Z`
checks it against a signer key you trust.

## Usage

```crystal
require "age-crystal"

# Generate a keypair
keypair = Age.keygen
puts keypair.public_key  # age1...
puts keypair.secret_key.value  # AGE-SECRET-KEY-1...

# Encrypt
ciphertext = Age.encrypt("hello world", keypair.public_key)

# Decrypt
plaintext = Age.decrypt_string(ciphertext, keypair.secret_key)
```

Keys are compatible with the `age` CLI and any other age implementation:

```sh
# Encrypt in Crystal, decrypt with age CLI
echo "AGE-SECRET-KEY-1..." > key.txt
age --decrypt -i key.txt ciphertext.age
```

### Streaming

The `Bytes` functions hold the whole payload in memory. For files, use the `IO`
overloads: they read, seal and write one 64 KiB chunk at a time, so memory use does
not grow with the input, and decryption writes nothing before the header authenticates.

```crystal
File.open("secret.tar", "r") do |input|
  File.open("secret.tar.age", "w") do |output|
    Age.encrypt(input, output, keypair.public_key)
  end
end

File.open("secret.tar.age", "r") do |input|
  File.open("secret.tar", "w") do |output|
    Age.decrypt(input, output, keypair)
  end
end
```

Decryption writes each 64 KiB chunk as soon as it authenticates, so a file
corrupted near the end has already left a plaintext prefix in the output by the
time `Age::Error` is raised. That is inherent to constant-memory streaming (the
Go implementation behaves the same way). Treat any error as fatal for the whole
output: discard it, or decrypt to a temporary file and rename it only after
`Age.decrypt` returns:

```crystal
begin
  File.open("secret.tar.age", "r") do |input|
    File.open("secret.tar.tmp", "w") do |output|
      Age.decrypt(input, output, keypair)
    end
  end
  File.rename("secret.tar.tmp", "secret.tar")
rescue error
  File.delete?("secret.tar.tmp")
  raise error
end
```

### Passphrases

The same API accepts a passphrase, which writes an `scrypt` stanza instead of an
X25519 one. The work factor is the base-two logarithm of scrypt's N and defaults to
18, matching the `age` CLI:

```crystal
ciphertext = Age.encrypt("hello world", "correct horse battery staple")
Age.decrypt_string(ciphertext, "correct horse battery staple")  # => "hello world"

# A lower work factor is faster to write and read, and weaker.
ciphertext = Age.encrypt("hello world", "passphrase", log_n: 14)
```

An scrypt stanza must be the only stanza in a header, so mixing a passphrase
recipient with other recipients raises `Age::Error`.

A string that looks like an age, plugin or SSH key is refused as a passphrase, because
it is nearly always a recipient that was not wrapped: `Age.encrypt(data, "age1...")`
would otherwise produce a file that anyone who knows the public key can open. Pass
`Age::PublicKey.new("age1...")` to encrypt to a key, or an `Age::ScryptRecipient` if you
really mean the string as a passphrase. Empty passphrases are refused everywhere.

`Age.decrypt(data, passphrase)` caps the stanza's work factor at
`Age::ScryptIdentity::DEFAULT_MAX_LOG_N` (22), which bounds what a hostile file can demand:
at the cap one decryption costs about 11 seconds and 4 GiB of peak memory. With
a tighter budget, wrap the passphrase in an `Age::ScryptIdentity` and lower the
ceiling; a stanza asking for more is refused:

```crystal
identity = Age::ScryptIdentity.new("correct horse battery staple", max_log_n: 18)
Age.decrypt(ciphertext, identity)
```

### Multiple recipients

Every recipient gets its own stanza wrapping the same file key, so any one of the
matching identities can decrypt:

```crystal
Age.encrypt("shared", [alice.public_key, bob.public_key])

# Any mix of recipient types, except that a scrypt recipient must be the only
# one, and a post-quantum recipient cannot sit next to a classical one because
# that would downgrade the file to the classical stanza.
Age.encrypt("shared", [
  Age::X25519Recipient.new(alice.public_key),
  Age::SSH::Recipient.new(File.read("bob.pub")),
])
```

### ASCII armor

`armor: true` writes the PEM-like text form produced by `age -a`. Decryption detects
armored input automatically, so no flag is needed on the way back:

```crystal
armored = Age.encrypt("hello world", keypair.public_key, armor: true)
Age.decrypt_string(armored, keypair)  # => "hello world"

Age.encrypt(input, output, keypair.public_key, armor: true)
```

Armor is streamed in both directions, so the constant-memory property holds for
armored files too.

Parsing is strict, matching the Go implementation: the marker lines must match
exactly and only whitespace may surround the block (at most 1024 bytes before
and after it). Text pasted around a copied block is rejected, not skipped, so
trim a message down to the armor before decrypting.

### SSH recipients and identities

SSH keys work in both directions for `ssh-ed25519` and `ssh-rsa` (2048 bits or
more to encrypt, 1024 bits or more to decrypt, like the Go CLI). Encrypt to a
public key, decrypt with the matching OpenSSH private key:

```crystal
sealed = Age.encrypt("hello", Age::SSH::Recipient.new(File.read("id_ed25519.pub")))
Age.decrypt_string(sealed, Age::SSH::Identity.new(File.read("id_ed25519")))
```

The private key has to be an unencrypted `openssh-key-v1` container. A
passphrase-protected key needs bcrypt_pbkdf, which this shard does not implement,
so `Age::SSH::Identity` rejects those with an `Age::Error`.

### Plugins

An `age-plugin` binary can be used directly. The shard speaks the `recipient-v1`
and `identity-v1` state machines over the plugin's stdin and stdout:

```crystal
recipient = Age::Plugin::Recipient.new(["age-plugin-example"], "age1example1...")
sealed = Age.encrypt("hello", recipient)

identity = Age::Plugin::Identity.new(["age-plugin-example"], "AGE-PLUGIN-EXAMPLE-1...")
Age.decrypt_string(sealed, identity)
```

`Plugin::Recipient#wrap_all` returns every stanza the plugin produced, and
`Age.encrypt` writes all of them; `#wrap` raises when a plugin answers with more
than one stanza. Interactive messages (passphrase prompts, touch confirmation) are
answered `fail` and raise `Age::Error`, so only non-interactive plugins work.

Plugin I/O and exit have no timeout: a plugin that ignores EOF on stdin and
never exits blocks the call indefinitely (Go's client has no timeout either),
so run only plugin binaries you trust.

### Post-quantum recipients

`mlkem768x25519` is the ML-KEM-768 + X25519 hybrid from the age spec, interoperable
with the Go CLI's post-quantum recipient:

```crystal
identity = Age::MLKEM768X25519Identity.new("AGE-SECRET-KEY-PQ-1...")
sealed = Age.encrypt("hello", Age::MLKEM768X25519Recipient.new(identity.public_key))
Age.decrypt_string(sealed, identity)
```

A file cannot be encrypted to both a post-quantum and a classical recipient, because
that would downgrade it to the classical one; `Age.encrypt` raises `Age::Error` for
such a mix.

### P-256 hardware keys

`p256tagv2` wraps the file key to a P-256 recipient (`age1tag1...`) with HPKE, tagged so a
hardware token can tell whether a stanza is addressed to it before asking for user
presence. It is the stanza age v1.4.0 writes; the legacy `p256tag` stanza is no longer
produced, but the identity still reads it:

```crystal
recipient = Age::P256TagV2Recipient.new("age1tag1...")
sealed = Age.encrypt("hello", recipient)
```

`mlkem768p256tagv2` (`age1tagpq1...`) is the post-quantum hybrid of the same idea
(ML-KEM-768 plus P-256), and like `mlkem768x25519` it cannot be mixed with classical
recipients: `Age::MLKEM768P256TagV2Recipient`.

The age spec defines only the recipient side of the tagged types, leaving identities
to plugins. `Age::P256TagV2Identity` (`AGE-SECRET-KEY-TAG-1...`, a P-256 scalar) and
`Age::MLKEM768P256TagV2Identity` (`AGE-SECRET-KEY-TAGPQ-1...`, a 32-byte seed) are this
shard's own encodings, useful for testing and for software-held keys, but they are not
portable to other implementations. The older `Age::P256TagRecipient` and
`Age::P256TagIdentity` keep the v1 stanza and are only useful for old files.

## API

### `Age.keygen`

Returns a fresh `Age::Keypair` with a random X25519 keypair.

`SecretKey#to_s` and `#inspect` are redacted on purpose, so `"#{keypair.secret_key}"`
in a log line prints `AGE-SECRET-KEY-1...[REDACTED]`, not the key. Call `#value` to get
the real string, for example to write it to a file:

```crystal
File.write("age.key", keypair.secret_key.value, perm: 0o600)
```

### `Age.keygen_pq`

Returns a fresh `Age::Keypair` holding a post-quantum (mlkem768x25519, X-Wing) key:
an `age1pq1...` public key and an `AGE-SECRET-KEY-PQ-1...` secret key. It works with
the same entry points as `keygen` (`encrypt`, `decrypt`, `decrypt_string`,
`keypair_from_secret`, `SecretKey#public_key`), dispatching on the key prefix. A file
cannot be encrypted to a post-quantum key and a classical key at once; `Age.encrypt`
raises `Age::Error`. The public key is 1959 characters long.

### `Age.keypair_from_secret`

```crystal
Age.keypair_from_secret(secret_key : String) : Keypair
```

Reconstructs the full keypair from an existing secret key string. Use this when you
need the corresponding public key without generating a new keypair (e.g. re-enrollment
with an existing key).

### `Age.encrypt`

```crystal
Age.encrypt(data : Bytes | String, recipient : PublicKey, armor : Bool = false) : Bytes
Age.encrypt(data : Bytes | String, recipients : Array(PublicKey), armor : Bool = false) : Bytes
Age.encrypt(data : Bytes | String, recipient : Recipient, armor : Bool = false) : Bytes
Age.encrypt(data : Bytes | String, recipients : Enumerable(Recipient), armor : Bool = false) : Bytes
Age.encrypt(data : Bytes | String, passphrase : String, armor : Bool = false, log_n : Int32 = Scrypt::DEFAULT_LOG_N) : Bytes
Age.encrypt(input : IO, output : IO, recipient : PublicKey | Recipient, armor : Bool = false) : Nil
Age.encrypt(input : IO, output : IO, recipients : Array(PublicKey), armor : Bool = false) : Nil
Age.encrypt(input : IO, output : IO, recipients : Enumerable(Recipient), armor : Bool = false) : Nil
Age.encrypt(input : IO, output : IO, passphrase : String, armor : Bool = false, log_n : Int32 = Scrypt::DEFAULT_LOG_N) : Nil
```

Encrypts `data` for one or more recipients. Each call produces a different ciphertext
(ephemeral key per encryption) and every recipient gets its own stanza.

### `Age.decrypt`

```crystal
Age.decrypt(ciphertext : Bytes, identity : SecretKey | Keypair | Identity) : Bytes
Age.decrypt(ciphertext : Bytes, passphrase : String) : Bytes
Age.decrypt_string(ciphertext : Bytes, identity : SecretKey | Keypair | Identity) : String
Age.decrypt_string(ciphertext : Bytes, passphrase : String) : String
Age.decrypt(input : IO, output : IO, identity : SecretKey | Keypair | Identity) : Nil
Age.decrypt(input : IO, output : IO, passphrase : String) : Nil
```

Decrypting with a `Keypair` skips deriving the public key, which is one X25519
scalar multiplication per call. Cache the keypair when decrypting many envelopes
with the same identity. A post-quantum `Keypair` also keeps its expanded
ML-KEM-768 identity after the first decrypt (shared by copies of the keypair), so
reuse one; decrypting with a bare post-quantum `SecretKey` re-expands the key every
call. Binary and armored ciphertext are both accepted, and stanzas
addressed to other recipients, or of types this shard does not implement, are skipped.

## Key types

- `Age::PublicKey`: wraps `age1...` strings
- `Age::SecretKey`: wraps `AGE-SECRET-KEY-1...` (or post-quantum `AGE-SECRET-KEY-PQ-1...`) strings; `#public_key` derives the matching public key
- `Age::Keypair`  : holds both, returned by `Age.keygen` and `Age.keygen_pq`
- `Age::X25519Recipient`, `Age::ScryptRecipient`, `Age::SSH::Recipient`, `Age::Plugin::Recipient`, `Age::P256TagRecipient`, `Age::P256TagV2Recipient`, `Age::MLKEM768X25519Recipient`, `Age::MLKEM768P256TagV2Recipient`, `Age::StanzaRecipient`: recipients for the multi-recipient API
- `Age::X25519Identity`, `Age::ScryptIdentity`, `Age::SSH::Identity`, `Age::Plugin::Identity`, `Age::P256TagIdentity`, `Age::P256TagV2Identity`, `Age::MLKEM768X25519Identity`, `Age::MLKEM768P256TagV2Identity`: identities for the generic `decrypt` overloads
- `Age::Armor`: `encode` / `detect` / `Reader` / `Writer` for the ASCII armor form

The two key structs validate their prefix on construction and their length, HRP and
Bech32 checksum when they are used, raising `Age::Error` on any mismatch.

`Age::StanzaRecipient` is an escape hatch for stanza types this shard cannot wrap
itself, such as age plugins: the caller supplies the finished stanza and is responsible
for having wrapped the file key in it. The type and arguments must be non-empty printable
ASCII without spaces, as the format requires, or `Age.encrypt` raises `Age::Error`.

## Files from untrusted sources

- **age does not authenticate the sender.** Anyone who knows a public key can write a file
  that decrypts with its private key. A successful decryption proves that the file was not
  altered, not who wrote it. Sign the file if that matters.
- **Passphrases cost what the file asks for.** Lower `max_log_n` (see
  [Passphrases](#passphrases)) when decrypting files from strangers.
- **The output has no size limit.** Payloads are not compressed, so plaintext is never
  larger than the ciphertext; limit the size of the input you accept.
- **Streamed output is only complete when `Age.decrypt` returns** (see
  [Streaming](#streaming)).
- Error messages may quote a short, sanitised piece of the file. They never contain
  terminal control characters from it.

## Performance

Measured with `bench/bench.cr` on one Linux x86-64 machine, release build:

| Operation | Time | Throughput |
|-----------|------|------------|
| X25519 scalar multiplication | 43 us | |
| `keygen` | 42 us | |
| encrypt 1 KiB | 104 us | |
| decrypt 1 KiB | 63 us | |
| encrypt 1 MiB | 2.4 ms | ~435 MiB/s |
| decrypt 1 MiB | 2.3 ms | ~460 MiB/s |
| encrypt 1 MiB armored | 2.9 ms | ~350 MiB/s |
| decrypt 1 MiB armored | 3.1 ms | ~325 MiB/s |
| ChaCha20-Poly1305, 1 MiB | 2.2 ms | ~480 MiB/s |
| SHA-256, 1 MiB | 3.2 ms | ~330 MiB/s |
| HMAC-SHA-256, 1 MiB | 3.2 ms | ~320 MiB/s |

Small messages are dominated by the two X25519 scalar multiplications (about 43 us
each); large ones by the AEAD. Everything is branch free and heap free on the hot
paths: no per-block allocations, no whole-payload copies, and no `BigInt`. The
armored rows pay one extra pass over the base64 text: lines are decoded in groups
and encoded into a reused buffer, so the wrapper adds about a third of the time
the AEAD takes rather than doubling it.

Streaming a 100 MiB file round trip through `Age.encrypt(IO, IO, ...)` and
`Age.decrypt(IO, IO, ...)` takes about 0.5 s and peaks at 3.4 MiB of resident memory,
because memory use does not follow the payload size.

## Limitations

- Recipients: native X25519, passphrase (scrypt), SSH (`ssh-ed25519` and `ssh-rsa`, both
  directions), age plugins (`Age::Plugin::Recipient` / `Age::Plugin::Identity`), and arbitrary
  finished stanzas through `Age::StanzaRecipient`.
- SSH private keys have to be unencrypted (`openssh-key-v1` with `cipher "none"`).
  Passphrase-protected keys need bcrypt_pbkdf, which is not implemented, and raise `Age::Error`.
- `mlkem768x25519`, `p256tagv2` and `mlkem768p256tagv2` are implemented as the age spec and
  age v1.4.0 define them. The legacy `p256tag` and `mlkem768p256tag` stanzas are accepted
  when decrypting (`P256TagV2Identity`, `MLKEM768P256TagV2Identity`) and never written by
  the v2 recipient classes. `Age.encrypt` with a `PublicKey` dispatches only `age1...` and
  `age1pq1...`; construct the tagged recipient classes directly.
- HPKE is limited to empty associated data, which is all the age spec uses; a non-empty
  AAD raises `Age::Error` rather than producing a wrong tag.
- Plugin identities that ask the user for a passphrase or a confirmation cannot be driven:
  those requests are refused with an `Age::Error`, so only non-interactive plugins work.
- Secrets are wiped with `Age::Secure.zeroize`, which lowers to a volatile memset, so the
  optimizer cannot drop the write. It cannot reach values the compiler kept in registers or
  spilled to the stack, `String` bodies, or the runtime's own buffers. Constant-time behaviour
  is limited to `Age::ConstantTime.eq` and the branch-free primitives; there is no guarantee
  against a local attacker who observes memory or the scheduler.
- The constant-time checks run under Valgrind on x86-64 with the latest Crystal release. Other
  architectures and compiler versions are untested in that respect.
- The shard has not had an independent security audit.

## Error handling

Most failures raise `Age::Error`: bad key format, a decryption mismatch, a
malformed header, or a strict armor violation. Two cases differ on purpose.
The `IO` overloads propagate `IO::Error` from the underlying streams unchanged,
and misuse at construction or wrap time raises `ArgumentError` instead (scrypt
work factors outside 1..30, a wrong file-key size handed to a raw stanza wrap),
because those are caller bugs rather than data failures. An empty passphrase
raises `Age::Error`, since it usually comes from user input.

## Testing

```sh
crystal spec
```

The suite pins the primitives against published vectors (RFC 7748, RFC 8439, RFC 4231,
RFC 5869, RFC 7914, FIPS 180-4, FIPS 202, RFC 9180 A.5, one block of the NIST ML-KEM-768 KAT, the C2SP CCTV ML-KEM vectors with Go's accumulated hashes, BIP-173)
and decrypts files recorded from the Go `age` CLI, including an armored passphrase file. A live interop group runs the real `age`
binary when it is on `PATH` and skips otherwise. Four slow checks (the RFC 7748
1,000,000-iteration vector, the FIPS 180-4 1,000,000-byte SHA-512 vector, the
default-work-factor passphrase fixture, and the 10,000-test ML-KEM-768 accumulated
hash) run only with `AGE_SLOW_TESTS=1`.

Two external suites run on every `crystal spec`: all 147 files of the
[C2SP age testkit](https://github.com/C2SP/CCTV/tree/main/age), the hostile-file corpus the Go
implementation is tested with, and 1,045 [Project Wycheproof](https://github.com/C2SP/wycheproof)
vectors for X25519, ChaCha20-Poly1305, P-256, HKDF and RSA-OAEP.

A randomized corpus in `spec/fuzz_spec.cr` feeds random and mutated ciphertexts to
`Age.decrypt` and asserts that only `Age::Error` escapes, that accepted headers and armor
have exactly one encoding, and that altered files never release altered plaintext; raise
the iteration count with `AGE_FUZZ_ITERATIONS`.

The checks that are too slow for every push live in `.github/workflows/nightly.yml`:
the `AGE_SLOW_TESTS` vectors, a 20,000-input fuzz run, and an assertion that the
zeroization wipe really compiles to a volatile store. `bench/bench.cr` accepts optional
latency budgets through `AGE_BENCH_MAX_US`, which the nightly workflow uses when the
repository variable of that name is set.

## License

Apache-2.0
