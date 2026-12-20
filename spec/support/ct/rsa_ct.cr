# Constant-time check for RSA decryption, ctgrind style. The secret key
# material is marked undefined to Valgrind's memcheck, so any conditional jump
# or memory index that depends on it is reported and fails the run:
#
#   crystal build --release -o /tmp/rsa-ct spec/support/ct/rsa_ct.cr
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/rsa-ct
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/rsa-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: the private exponent d, the CRT primes p and q, and iqmp.
# What stays public: the modulus, the ciphertext, the label, and the key shape
# (their byte lengths are in the key file and the checks on them are documented
# in `src/age/rsa.cr`). What is declassified and why: the key-validity outcomes
# (malformed d, whether a CRT hint matches), OAEP's uniform success/failure and
# returned message length (which the caller learns from the result or the single
# decryption error), and the final decrypted message once decryption is over.
# The OAEP block itself stays undefined through OAEP decoding, so a branch on
# its bytes is still reported.

require "../../../src/age-crystal"
require "./valgrind"

module Age::RSA
  # Outcomes the RSA code documents as public (key validity, OAEP validity and
  # length) are passed through `declassify`; mark them defined so the memcheck
  # report stays focused on the secret key material and CRT arithmetic.
  private def self.declassify(bytes : Bytes) : Nil
    Valgrind.make_defined(bytes)
  end

  # Direct handles on the private exponentiations for the textbook and wide
  # shape checks below. The real `oaep_decrypt` path is driven directly after
  # them with every secret input marked undefined, so its CRT validation and
  # OAEP decoding also run under memcheck; these wrappers keep the small-limb
  # and fixed-window vectors independent of the public checks.
  def self.ct_mod_pow(modulus : Bytes, exponent : Bytes, base : Bytes) : Bytes
    len = (modulus.size + 3) // 4
    n = to_limbs(modulus, len)
    c = to_limbs(base, len)
    e = to_limbs(exponent, n.size)
    m = mod_pow_secret(c, e, n)
    out = to_bytes(m, modulus.size)
    wipe(m)
    wipe(n)
    wipe(c)
    wipe(e)
    out
  end

  def self.ct_crt_mod_pow(modulus : Bytes, exponent : Bytes, base : Bytes, crt : CrtParameters) : Bytes
    len = (modulus.size + 3) // 4
    n = to_limbs(modulus, len)
    c = to_limbs(base, len)
    e = to_limbs(exponent, n.size)
    m = crt_mod_pow(c, e, n, crt)
    out = to_bytes(m, modulus.size)
    wipe(m)
    wipe(n)
    wipe(c)
    wipe(e)
    out
  end
end

# Deliberately leaky positive control: a branch with a side effect (so the
# optimizer cannot turn it into a select) and a table lookup, both on a secret.
LEAK_TABLE = StaticArray(UInt8, 256).new { |i| (i * 7).to_u8! }

@[NoInline]
def leaky(secret : Bytes) : UInt8
  puts "leak branch taken" if secret[0] == 0x42_u8
  LEAK_TABLE[secret[1]]
end

# Deterministic fill so a run is reproducible.
def filled(size : Int32, tag : UInt8) : Bytes
  bytes = Bytes.new(size)
  size.times { |i| bytes[i] = (i * 31 + tag * 7 + 13).to_u8! }
  bytes
end

# Redundant leading zero bytes, as SSH mpint padding, in front of a secret.
def zero_prefixed(bytes : Bytes, zeros : Int32) : Bytes
  padded = Bytes.new(bytes.size + zeros)
  bytes.copy_to(padded + zeros)
  padded
end

# A GC pass would scan memory holding undefined (secret) words and branch on
# them inside the collector, which is noise rather than a finding.
GC.disable

under = Valgrind.running?
puts under ? "running under Valgrind" : "not running under Valgrind: client requests are no-ops"

if ARGV.includes?("--leaky")
  secret = filled(2, 0x11_u8)
  Valgrind.make_undefined(secret)
  leaky(secret)
  exit 0
end

# The textbook RSA example: p = 61, q = 53, n = 3233, e = 17, d = 2753, so
# 65^17 mod 3233 = 2790 and the private exponentiation of 2790 recovers 65.
n = "0ca1".hexbytes
c = "0ae6".hexbytes
d = "0ac1".hexbytes
plaintext = "0041".hexbytes

Valgrind.make_undefined(d)
message = Age::RSA.ct_mod_pow(n, d, c)
Valgrind.make_defined(message)
Valgrind.make_defined(d)
abort "RSA private exponentiation did not match the textbook vector" unless message == plaintext

# The same operation through the CRT path (iqmp = q^-1 mod p = 38), which is
# what a key with a consistent hint actually runs, with d and the CRT values
# all marked secret at once.
short_p = "3d".hexbytes
short_q = "35".hexbytes
short_iqmp = "26".hexbytes
short_crt = Age::RSA::CrtParameters.new(short_p, short_q, short_iqmp)
Valgrind.make_undefined(d)
Valgrind.make_undefined(short_p)
Valgrind.make_undefined(short_q)
Valgrind.make_undefined(short_iqmp)
message = Age::RSA.ct_crt_mod_pow(n, d, c, short_crt)
Valgrind.make_defined(message)
Valgrind.make_defined(d)
Valgrind.make_defined(short_p)
Valgrind.make_defined(short_q)
Valgrind.make_defined(short_iqmp)
abort "RSA CRT exponentiation did not match the textbook vector" unless message == plaintext

# A full-width modulus, cross-checked against a run with the exponent marked
# public, so the fixed window is exercised at a realistic limb count.
wide_n = filled(32, 3_u8)
wide_n[0] = 0xc3_u8
wide_n[31] |= 1_u8
wide_c = filled(32, 4_u8)
wide_d = filled(32, 5_u8)
reference = Age::RSA.ct_mod_pow(wide_n, wide_d, wide_c)
Valgrind.make_undefined(wide_d)
message = Age::RSA.ct_mod_pow(wide_n, wide_d, wide_c)
Valgrind.make_defined(message)
Valgrind.make_defined(wide_d)
abort "RSA fixed-window exponentiation diverged from the public run" unless message == reference

# The 1024-bit OAEP vector pinned in spec/rsa_spec.cr. Each full key set is
# marked undefined so the real oaep_decrypt path, not only the exponentiation
# wrappers, runs under memcheck: fixed-width parsing, CRT validation and OAEP
# decoding all stay covered.
ct_label = "age-encryption.org/v1/ssh-rsa"
ct_n = ("e89a3e41d4217f7d1c6d77dee4d0453b78fb5524c8de60995e9892020100ce60" \
        "6896a8a31a7af33484a9bfeb9aad6db8f8b7a863a41e4229cf14ba3c875142a3" \
        "8172d2f60294629768730c2fb29df2760de97a85907edfa6c93f7100c690529c" \
        "7c2d2893e353fbca80b2742b3a38bb6faa80b3c3f306b71a8908841b32ee06d9").hexbytes
ct_d = ("22e0b60322eedef200a83d7833b1332066d4b100b209fe4c210e199ea94dd8a4" \
        "462a8920e3e099c53f3b40e6f02b9f2f44442dc0bb243a6190869822695bfaf4" \
        "c64d5e0a1e2b5ae07d85793162b5866ff8928d4e06f659b53b249369285a5a95" \
        "efafaa70e0ce2597d2b8de9ac6c755366420c6e9526823e9ce1c8466ae295801").hexbytes
ct_c = ("26be770a69116493d3c7143e4b73b725b80cb3db6ef1de29ff273f65293d2283" \
        "20b799a87b78cc30ac026167759b6e99b1e5cb1a4ab304a5b0944106a97bb2e3" \
        "2f51e9134fbd310788b4dc33ca46aab40479a2853f661ebeb365c24a7e67edb2" \
        "cb759eb56ee57d34792bbeb8a6e3942b756eaad60ee2c8e4268a658c36d22314").hexbytes
ct_p = ("f74375205dd31a03b1ba947574abccaf102950d761d1f39271e86bc32618048e" \
        "4d11e05f4f1c66c7e0353db6265c8f7dfaf95638b2b05f5fd7ed80ef50371b01").hexbytes
ct_q = ("f0d22ca362e9a2820a8020a4ce08d579e8316f31cf3749320af6e10988196765" \
        "28feba29b59d0a012f97eea51438cedf48f67f1ee5f4979b60d5c19f6e8723d9").hexbytes
ct_iqmp = ("ceb2517f2d6b3014c2569d544a658493b96d860f4b1b947a69039e4d362e4c19" \
           "cba8581f87b9013ff7de2e7ef9630b3489c07ca25ed6c1fcf231a7920ac20b68").hexbytes
ct_expected = "00112233445566778899aabbccddeeff".hexbytes
ct_bad = ct_c.dup
ct_bad[ct_bad.size - 1] ^= 0x01_u8

# Plain private exponent, valid ciphertext, with redundant leading zero bytes
# that the fixed-width parser has to walk without an early exit.
ct_padded_d = zero_prefixed(ct_d, 5)
Valgrind.make_undefined(ct_padded_d)
message = Age::RSA.oaep_decrypt(ct_n, ct_padded_d, ct_c, ct_label)
Valgrind.make_defined(message)
Valgrind.make_defined(ct_padded_d)
abort "RSA OAEP decryption did not match the padded-exponent vector" unless message == ct_expected

# Plain private exponent, invalid ciphertext: the uniform OAEP failure must
# come out as Age::Error without leaking through a branch on secret-derived
# decoded bytes.
Valgrind.make_undefined(ct_d)
invalid_error = begin
  Age::RSA.oaep_decrypt(ct_n, ct_d, ct_bad, ct_label)
  nil
rescue ex : Age::Error
  ex
end
Valgrind.make_defined(ct_d)
abort "RSA OAEP decryption accepted a corrupted ciphertext" unless invalid_error
abort "unexpected error for a corrupted ciphertext: #{invalid_error.message}" unless invalid_error.message == "RSA OAEP decryption error"

# CRT path, valid ciphertext: d, p, q and iqmp are all marked undefined at the
# same time, including redundant leading zero bytes on each CRT input.
ct_padded_p = zero_prefixed(ct_p, 5)
ct_padded_q = zero_prefixed(ct_q, 1)
ct_padded_iqmp = zero_prefixed(ct_iqmp, 3)
ct_crt = Age::RSA::CrtParameters.new(ct_padded_p, ct_padded_q, ct_padded_iqmp)
ct_crt_d = zero_prefixed(ct_d, 5)
Valgrind.make_undefined(ct_crt_d)
Valgrind.make_undefined(ct_padded_p)
Valgrind.make_undefined(ct_padded_q)
Valgrind.make_undefined(ct_padded_iqmp)
message = Age::RSA.oaep_decrypt(ct_n, ct_crt_d, ct_c, ct_label, ct_crt)
Valgrind.make_defined(message)
Valgrind.make_defined(ct_crt_d)
Valgrind.make_defined(ct_padded_p)
Valgrind.make_defined(ct_padded_q)
Valgrind.make_defined(ct_padded_iqmp)
abort "RSA CRT OAEP decryption did not match the vector" unless message == ct_expected

# CRT path, invalid ciphertext, with the same secret key material undefined.
ct_crt_plain = Age::RSA::CrtParameters.new(ct_p, ct_q, ct_iqmp)
Valgrind.make_undefined(ct_d)
Valgrind.make_undefined(ct_p)
Valgrind.make_undefined(ct_q)
Valgrind.make_undefined(ct_iqmp)
invalid_error = begin
  Age::RSA.oaep_decrypt(ct_n, ct_d, ct_bad, ct_label, ct_crt_plain)
  nil
rescue ex : Age::Error
  ex
end
Valgrind.make_defined(ct_d)
Valgrind.make_defined(ct_p)
Valgrind.make_defined(ct_q)
Valgrind.make_defined(ct_iqmp)
abort "RSA CRT OAEP decryption accepted a corrupted ciphertext" unless invalid_error
abort "unexpected error for a CRT corrupted ciphertext: #{invalid_error.message}" unless invalid_error.message == "RSA OAEP decryption error"

# An inconsistent CRT hint: the declassified key-shape outcome is false and the
# plain exponentiation must take over, with d, p, q and iqmp still undefined.
wrong_iqmp = ct_iqmp.dup
wrong_iqmp[wrong_iqmp.size - 1] ^= 0x01_u8
ct_crt_wrong = Age::RSA::CrtParameters.new(ct_p, ct_q, wrong_iqmp)
Valgrind.make_undefined(ct_d)
Valgrind.make_undefined(ct_p)
Valgrind.make_undefined(ct_q)
Valgrind.make_undefined(wrong_iqmp)
message = Age::RSA.oaep_decrypt(ct_n, ct_d, ct_c, ct_label, ct_crt_wrong)
Valgrind.make_defined(message)
Valgrind.make_defined(ct_d)
Valgrind.make_defined(ct_p)
Valgrind.make_defined(ct_q)
Valgrind.make_defined(wrong_iqmp)
abort "RSA CRT fallback did not match the vector" unless message == ct_expected

puts "RSA constant-time check finished"
