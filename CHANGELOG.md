# Changelog

## Unreleased

### Security

- RSA decryption with CRT parameters (ssh-rsa keys) could branch on the secret CRT
  primes inside `Age::RSA.double_mod!`. LLVM turned the masked subtraction into a
  conditional jump on the secret borrow, which is a possible timing side channel.
  The mask is now kept opaque, as the other masked selects in the RSA code already
  are. No practical timing attack has been demonstrated.
- **v0.9.0 is affected** when built with Crystal 1.22.3 (LLVM 22.1.3). Its release
  build of `double_mod!` has the same conditional jump on the secret borrow, and a
  Valgrind probe that marks the CRT primes secret reports it. The constant-time
  harness shipped with v0.9.0 marks only the private exponent, so it did not catch
  this. Users of ssh-rsa keys should upgrade to the first release that includes
  this fix.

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
