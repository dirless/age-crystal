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
Age.encrypt(data : Bytes | String, recipient : PublicKey) : Bytes
Age.encrypt(input : IO, output : IO, recipient : PublicKey) : Nil
```

Encrypts `data` for `recipient`. Each call produces a different ciphertext
(ephemeral key per encryption).

### `Age.decrypt`

```crystal
Age.decrypt(ciphertext : Bytes, identity : SecretKey | Keypair) : Bytes
Age.decrypt_string(ciphertext : Bytes, identity : SecretKey | Keypair) : String
Age.decrypt(input : IO, output : IO, identity : SecretKey | Keypair) : Nil
```

Decrypting with a `Keypair` skips deriving the public key, which is one X25519
scalar multiplication per call. Cache the keypair when decrypting many envelopes
with the same identity.

## Key types

- `Age::PublicKey`: wraps `age1...` strings
- `Age::SecretKey`: wraps `AGE-SECRET-KEY-1...` strings; `#public_key` derives the matching public key
- `Age::Keypair`  : holds both, returned by `Age.keygen`

The two key structs validate their prefix on construction and their length, HRP and
Bech32 checksum when they are used, raising `Age::Error` on any mismatch.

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

- X25519 recipients only: no scrypt/passphrase recipients, no SSH recipients, no plugin stanzas.
- One recipient per encryption call. Decryption does skip stanzas written for other recipients or of unknown type.
- Binary format only: ASCII-armored (`age -a`) files are not supported.
- Not hardened against a local attacker who can observe memory (no zeroization), and Crystal's
  garbage collector does not offer constant-time guarantees for the secrets themselves.

## Error handling

All functions raise `Age::Error` on failure (bad key format, decryption mismatch, etc.).

## Testing

```sh
crystal spec
```

The suite pins the primitives against published vectors (RFC 7748, RFC 8439, RFC 4231,
RFC 5869, FIPS 180-4, BIP-173) and decrypts files recorded from the Go `age` CLI. A
live interop group runs the real `age` binary when it is on `PATH` and skips otherwise.

## License

Apache-2.0
