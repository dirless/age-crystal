# Wycheproof vectors

`wycheproof.txt` is derived from the `testvectors_v1` files of
https://github.com/C2SP/wycheproof at commit
cb2308fa39a7451e03405ef4796d62dc9924d82d, licensed under the Apache License 2.0
(https://www.apache.org/licenses/LICENSE-2.0).

Changes from the originals: the JSON was flattened to one line per test, with
only the fields the specs read, and `-` for an empty value. Included are every
test of `x25519_test`, `ecdh_secp256r1_ecpoint_test` (private keys padded to 32
bytes) and `rsa_oaep_2048_sha256_mgf1sha256_test`, the empty-AAD tests of
`chacha20_poly1305_test`, and the tests of `hkdf_sha256_test` up to 1024 output
bytes. The result column is V (valid), I (invalid) or A (acceptable).
`spec/wycheproof_spec.cr` runs them.
