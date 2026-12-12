# Constant-time check for ML-KEM-768, ctgrind style. Secret inputs are marked
# undefined to Valgrind's memcheck, so any conditional jump or memory index
# that depends on them is reported as "Conditional jump or move depends on
# uninitialised value(s)" (or "Use of uninitialised value") and fails the run:
#
#   crystal build --release -o /tmp/mlkem-ct spec/support/ct/mlkem_ct.cr
#   valgrind --error-exitcode=1 /tmp/mlkem-ct
#   valgrind --error-exitcode=1 /tmp/mlkem-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: the key generation seed, the ML-KEM decapsulation key's
# dk_pke and z parts, and the encapsulation message seed. What is declassified
# and why: the matrix seed rho (part of the public key, and sampled by
# rejection, which branches on it), and the final outputs (public key,
# ciphertext, shared secret) once the operation is over.

require "../../../src/age-crystal"
require "./valgrind"

module Age::MLKEM768
  # The hook the library calls on values it publishes anyway (rho).
  private def self.declassify(bytes : Bytes) : Nil
    Valgrind.make_defined(bytes)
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

# Key generation: the 64-byte seed d || z is secret.
seed = filled(64, 1_u8)
Valgrind.make_undefined(seed)
ek, dk = Age::MLKEM768.generate(seed)
Valgrind.make_defined(ek)
Valgrind.make_defined(dk)
Valgrind.make_defined(seed)

# Encapsulation: the ek is public, the 32-byte message seed is secret.
message = filled(32, 2_u8)
Valgrind.make_undefined(message)
ciphertext, shared = Age::MLKEM768.encapsulate(ek, message)
Valgrind.make_defined(ciphertext)
Valgrind.make_defined(shared)
Valgrind.make_defined(message)

# Decapsulation, valid ciphertext and a corrupted one (implicit rejection).
# The ciphertext is public. In dk, ek and H(ek) are public; dk_pke and z are
# the secret parts. The result is secret until it is declassified at the end.
bad = ciphertext.dup
bad[5] ^= 0x01_u8
[ciphertext, bad].each do |ct|
  key = dk.dup
  Valgrind.make_undefined(key[0, Age::MLKEM768::K * Age::MLKEM768::POLY_BYTES_12])
  Valgrind.make_undefined(key[key.size - 32, 32])
  recovered = Age::MLKEM768.decapsulate(key, ct)
  Valgrind.make_defined(recovered)
  Valgrind.make_defined(key)
  if ct.same?(ciphertext)
    abort "decapsulation did not recover the shared secret" unless recovered == shared
  else
    abort "implicit rejection returned the real secret" if recovered == shared
  end
end
puts "ML-KEM-768 constant-time check finished"
