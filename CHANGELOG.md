# Changelog

## Unreleased

- Valid armored files followed by several newlines (as few as 7) were refused, usually
  with "invalid base64 in body". This affects 0.8.0 to 0.9.1.
- Unicode whitespace, such as a no-break space, is accepted before and after the armor
  block, as Go `age` accepts it.
- A nightly differential fuzzer compares this shard with the Go `age` CLI.

## 0.9.1

Upgrade if you decrypt with ssh-rsa keys. The release also makes key and header
parsing stricter. Files written by earlier versions still decrypt.

### Security

- RSA decryption with CRT parameters (ssh-rsa keys) could branch on the secret CRT
  primes. The compiler turned a masked subtraction in the Montgomery setup into a
  conditional jump, which is a possible timing side channel. **0.9.0 is affected**:
  its code, built with Crystal 1.22.3, has the same jump. No practical attack has been
  demonstrated.
- Parsing the RSA private exponent and CRT parameters skipped leading zero bytes with
  an early exit, so its timing depended on secret values. They are now read into
  fixed-width buffers.
- An allocation failure while deriving HKDF or payload keys could leave a derived key
  in memory without wiping it.
- `Age::Format.parse_header` and `Age::Format.split` enforce the 1 MiB header limit that
  streaming decryption already had.
- X25519 and post-quantum key strings are refused when they are longer than their type
  allows, before they are decoded. Text quoted from them in key prefix errors is
  sanitised and capped.

### Stricter parsing

- `AGE-SECRET-KEY-TAG-1...` and `AGE-SECRET-KEY-TAGPQ-1...` identities must be upper
  case.
- `Age::Format.write_header` raises `Age::Error` for a header its own parser would
  refuse: no stanzas, too many stanzas or arguments, or more than 1 MiB. `Age.encrypt`
  already refused these.

### Other changes

- RSA keys whose two primes differ in size by more than the CRT code now allows decrypt
  with the plain private exponent, which is slower but gives the same result.
- Releases attach a source archive with a SHA-256 checksum and a build provenance
  attestation. See "Verifying releases" in the README.
- The constant-time harness covers the CRT primes and the full OAEP decryption, and
  fuzzing covers more RSA and plugin code with replayable failures.

## 0.9.0

A full security review of the shard. Files written by earlier versions still
decrypt; what changed is which malformed input and which calls are refused.

### Security

- `Age.encrypt(data, "age1...")`, with the key as a plain string, used the public
  key as an scrypt passphrase, so anyone who knew it could decrypt the file. Strings
  that look like age, plugin or SSH keys now raise `Age::Error`. **Check your code for
  this call, and re-encrypt any file it produced.**
- A hostile header with many `ssh-rsa` stanzas, built from nothing but the public key,
  could cost minutes of CPU. Decryption stops after 8 matching stanzas that fail.
- A newline or space in an `Age::StanzaRecipient` type or argument could write extra
  stanzas that the recipient-mixing checks never saw. Such stanzas are refused.
- An identity could return a file key of any size, down to an empty one. Only 16 bytes
  are accepted.
- `Age::HPKE::Context` kept working with an all-zero key after `#wipe`. It raises now.
- `Age::HPKE::Context#inspect` and `Age::RSA::CrtParameters#inspect` printed secrets.
- Error messages could carry terminal escape sequences and up to 1 MiB of text from a
  hostile file. Quoted text is sanitised and capped.
- A child process left behind by a plugin could block the caller indefinitely.

### Stricter parsing, matching Go `age`

- An empty final payload chunk after a full one is rejected.
- scrypt work factors with a sign or leading zeros (`+18`, `018`) are rejected.
- Armor bodies with the URL-safe base64 alphabet or embedded carriage returns are
  rejected, and a failed `Age::Armor::Reader` keeps failing.
- Empty passphrases are refused, for encryption and decryption.
- `AGE-SECRET-KEY-PQ-1...` identities must be upper case.

### Other changes

- A recipient that produces no stanza raises instead of being left out silently.
- More intermediate buffers are wiped: hash message schedules and padding, the last
  ChaCha20 keystream block, and the expected Poly1305 tag.
- `Age::SecretKey#==` runs in constant time, and `Age::HKDF::ZERO_SALT` is read-only.
- The test suite runs the C2SP age testkit and Project Wycheproof vectors.

Earlier versions are described in the
[GitHub releases](https://github.com/dirless/age-crystal/releases).
