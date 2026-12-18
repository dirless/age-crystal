# Constant-time check for RSA decryption, ctgrind style. The private exponent
# is marked undefined to Valgrind's memcheck, so any conditional jump or memory
# index that depends on it is reported and fails the run:
#
#   crystal build --release -o /tmp/rsa-ct spec/support/ct/rsa_ct.cr
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/rsa-ct
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/rsa-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: the private exponent. What stays public: the modulus, the
# ciphertext, and the shape of the CRT hint (their byte lengths are in the key
# file and the checks on them are documented in `src/age/rsa.cr`). What is
# declassified and why: the decrypted blocks, once the exponentiation is over.

require "../../../src/age-crystal"
require "./valgrind"

module Age::RSA
  # Direct handles on the private exponentiations for the constant-time check.
  # `oaep_decrypt` wraps them in deliberate checks (the OAEP validity gate, the
  # CRT hint validation) whose outcome reaches the caller through `Age::Error`
  # anyway; branching on those results would drown the memcheck report, so the
  # check drives the exponentiations themselves with the exponent marked
  # secret.
  def self.ct_mod_pow(modulus : Bytes, exponent : Bytes, base : Bytes) : Bytes
    len = (modulus.size + 3) // 4
    n = to_limbs(modulus, len)
    c = to_limbs(base, len)
    m = mod_pow_secret(c, exponent, n)
    out = to_bytes(m, modulus.size)
    wipe(m)
    wipe(n)
    wipe(c)
    out
  end

  def self.ct_crt_mod_pow(modulus : Bytes, exponent : Bytes, base : Bytes, crt : CrtParameters) : Bytes
    len = (modulus.size + 3) // 4
    n = to_limbs(modulus, len)
    c = to_limbs(base, len)
    m = crt_mod_pow(c, exponent, n, crt)
    out = to_bytes(m, modulus.size)
    wipe(m)
    wipe(n)
    wipe(c)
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
# what a key with a consistent hint actually runs.
crt = Age::RSA::CrtParameters.new("3d".hexbytes, "35".hexbytes, "26".hexbytes)
Valgrind.make_undefined(d)
message = Age::RSA.ct_crt_mod_pow(n, d, c, crt)
Valgrind.make_defined(message)
Valgrind.make_defined(d)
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

puts "RSA constant-time check finished"
