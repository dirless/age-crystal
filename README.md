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
```

Run `shards install`.

## Usage

```crystal
require "age-crystal"

# Generate a keypair
keypair = Age.keygen
puts keypair.public_key  # age1...
puts keypair.secret_key  # AGE-SECRET-KEY-1...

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

### Multiple recipients

Every recipient gets its own stanza wrapping the same file key, so any one of the
matching identities can decrypt:

```crystal
Age.encrypt("shared", [alice.public_key, bob.public_key])

recipients = [
  Age::X25519Recipient.new(alice.public_key),
  Age::ScryptRecipient.new("passphrase"),
]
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

### SSH recipients

SSH public keys can be used as recipients (`ssh-ed25519` and `ssh-rsa`, the latter
at 2048 bits or more). Only the encryption side is implemented: decrypting an
SSH-addressed file requires a SHA-512 based conversion of the private key, which
this shard does not implement.

```crystal
sealed = Age.encrypt("hello", Age::SSH::Recipient.new(File.read("id_ed25519.pub")))
```

## API

### `Age.keygen`

Returns a fresh `Age::Keypair` with a random X25519 keypair.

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
Age.encrypt(data : Bytes | String, recipients : Enumerable(Recipient), armor : Bool = false) : Bytes
Age.encrypt(data : Bytes | String, passphrase : String, armor : Bool = false, log_n : Int32 = Scrypt::DEFAULT_LOG_N) : Bytes
Age.encrypt(input : IO, output : IO, recipient : PublicKey | Recipient, armor : Bool = false) : Nil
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
with the same identity. Binary and armored ciphertext are both accepted, and stanzas
addressed to other recipients, or of types this shard does not implement, are skipped.

## Key types

- `Age::PublicKey`: wraps `age1...` strings
- `Age::SecretKey`: wraps `AGE-SECRET-KEY-1...` strings; `#public_key` derives the matching public key
- `Age::Keypair`  : holds both, returned by `Age.keygen`
- `Age::X25519Recipient`, `Age::ScryptRecipient`, `Age::SSH::Recipient`, `Age::StanzaRecipient`: recipients for the multi-recipient API
- `Age::X25519Identity`, `Age::ScryptIdentity`: identities for the generic `decrypt` overloads
- `Age::Armor`: `encode` / `detect` / `Reader` / `Writer` for the ASCII armor form

The two key structs validate their prefix on construction and their length, HRP and
Bech32 checksum when they are used, raising `Age::Error` on any mismatch.

`Age::StanzaRecipient` is an escape hatch for stanza types this shard cannot wrap
itself, such as age plugins: the caller supplies the finished stanza and is responsible
for having wrapped the file key in it.

## Performance

Measured with `bench/bench.cr` on one Linux x86-64 machine, release build:

| Operation | Time | Throughput |
|-----------|------|------------|
| X25519 scalar multiplication | 48 us | |
| `keygen` | 49 us | |
| encrypt 1 KiB | 120 us | |
| decrypt 1 KiB | 73 us | |
| encrypt 1 MiB | 2.4 ms | ~435 MiB/s |
| decrypt 1 MiB | 2.3 ms | ~460 MiB/s |
| ChaCha20-Poly1305, 1 MiB | 2.2 ms | ~480 MiB/s |
| SHA-256, 1 MiB | 3.2 ms | ~330 MiB/s |
| HMAC-SHA-256, 1 MiB | 3.2 ms | ~320 MiB/s |

Small messages are dominated by the two X25519 scalar multiplications (about 48 us
each); large ones by the AEAD. Everything is branch free and heap free on the hot
paths: no per-block allocations, no whole-payload copies, and no `BigInt`.

Streaming a 100 MiB file round trip through `Age.encrypt(IO, IO, ...)` and
`Age.decrypt(IO, IO, ...)` takes about 0.5 s and peaks at 3.4 MiB of resident memory,
because memory use does not follow the payload size.

## Limitations

- Recipients: native X25519, passphrase (scrypt), SSH (`ssh-ed25519` and `ssh-rsa`, encryption
  only) and arbitrary plugin stanzas through `Age::StanzaRecipient`. There is no age plugin
  protocol client, and SSH-addressed files cannot be decrypted here.
- No `age-plugin` and no p256tag / mlkem768x25519 (post-quantum) recipient types.
- Secrets are wiped with `Age::Secure.zeroize` on the way out, but Crystal has no volatile
  store, so the wipe is best effort against an aggressive optimizer. Constant-time behaviour
  is limited to `Age::ConstantTime.eq` and the branch-free primitives; there is no guarantee
  against a local attacker who observes memory or the scheduler.

## Error handling

All functions raise `Age::Error` on failure (bad key format, decryption mismatch, etc.).

## Testing

```sh
crystal spec
```

The suite pins the primitives against published vectors (RFC 7748, RFC 8439, RFC 4231,
RFC 5869, RFC 7914, FIPS 180-4, BIP-173) and decrypts files recorded from the Go `age`
CLI, including an armored passphrase file. A live interop group runs the real `age`
binary when it is on `PATH` and skips otherwise. Two slow checks (the RFC 7748
1,000,000-iteration vector and the default-work-factor passphrase fixture) run only
with `AGE_SLOW_TESTS=1`.

A randomized corpus in `spec/fuzz_spec.cr` feeds random and mutated ciphertexts to
`Age.decrypt` and asserts that only `Age::Error` escapes; raise the iteration count
with `AGE_FUZZ_ITERATIONS`.

## License

Apache-2.0
