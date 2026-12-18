# Constant-time check for X25519 scalar multiplication, ctgrind style. The
# scalar is marked undefined to Valgrind's memcheck, so any conditional jump or
# memory index that depends on it is reported as "Conditional jump or move
# depends on uninitialised value(s)" (or "Use of uninitialised value") and
# fails the run:
#
#   crystal build --release -o /tmp/x25519-ct spec/support/ct/x25519_ct.cr
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/x25519-ct
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/x25519-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: the scalar. What stays public: the peer point, which travels
# in the clear in every age stanza. What is declassified and why: the products,
# once the multiplication is over. The check drives `X25519.scalarmult`, the
# raw ladder: the low-order point rejection in `shared_secret` branches on the
# product, and its outcome reaches the caller as `Age::LowOrderError` anyway.

require "../../../src/age-crystal"
require "./valgrind"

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

# RFC 7748 section 6.1: alice's private scalar against bob's public key.
alice_private = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexbytes
bob_public = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".hexbytes
shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742".hexbytes

Valgrind.make_undefined(alice_private)
product = Age::X25519.scalarmult(alice_private, bob_public)
Valgrind.make_defined(product)
Valgrind.make_defined(alice_private)
abort "X25519 ladder did not match RFC 7748 section 6.1" unless product == shared

# The same ladder over synthetic inputs, cross-checked against a run with the
# scalar marked public, so the vector above cannot mask an input-dependent path.
scalar = filled(32, 1_u8)
peer = filled(32, 2_u8)
reference = Age::X25519.scalarmult(scalar, peer)
Valgrind.make_undefined(scalar)
product = Age::X25519.scalarmult(scalar, peer)
Valgrind.make_defined(product)
Valgrind.make_defined(scalar)
abort "X25519 ladder diverged from the public run" unless product == reference

puts "X25519 constant-time check finished"
