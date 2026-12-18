# Constant-time check for the P-256 scalar multiplications, ctgrind style. The
# scalar is marked undefined to Valgrind's memcheck, so any conditional jump or
# memory index that depends on it is reported and fails the run:
#
#   crystal build --release -o /tmp/p256-ct spec/support/ct/p256_ct.cr
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/p256-ct
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/p256-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: the scalar. What stays public: the peer point, which travels
# in the clear in every age stanza. What is declassified and why: the affine
# x coordinate, once the multiplication is over.

require "../../../src/age-crystal"
require "./valgrind"

module Age::P256
  # Direct handles on the two multiplications for the constant-time check. The
  # public wrappers around them run deliberate validation (the scalar range
  # check, point parsing, the point-at-infinity rejection in `to_affine`) whose
  # outcome reaches the caller through `Age::Error` anyway; branching on those
  # results would drown the memcheck report, so the check computes the affine
  # x coordinate straight from the product and keeps only the scalar secret.
  def self.ct_multiply_base(scalar : Bytes) : Bytes
    product = point_multiply_base(scalar)
    x = fe_mul(product.x, fe_inv(product.z))
    out = fe_to_bytes(x)
    Secure.zeroize(x.to_slice)
    Secure.zeroize(Slice.new(pointerof(product).as(UInt8*), sizeof(Point)))
    out
  end

  def self.ct_multiply(scalar : Bytes, peer : Bytes) : Bytes
    product = point_multiply(parse_point(peer), scalar)
    x = fe_mul(product.x, fe_inv(product.z))
    out = fe_to_bytes(x)
    Secure.zeroize(x.to_slice)
    Secure.zeroize(Slice.new(pointerof(product).as(UInt8*), sizeof(Point)))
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

# The SEC 1 compressed P-256 base point, for a base-point cross-check.
base_point = "026b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296".hexbytes

scalar = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexbytes
peer_private = filled(32, 4_u8)
peer = Age::P256.uncompressed_from_private(peer_private)

# Reference runs with the scalar marked public.
reference = Age::P256.shared_secret(scalar, peer)
base_reference = Age::P256.shared_secret(scalar, base_point)

Valgrind.make_undefined(scalar)
product = Age::P256.ct_multiply(scalar, peer)
base_product = Age::P256.ct_multiply_base(scalar)
Valgrind.make_defined(product)
Valgrind.make_defined(base_product)
Valgrind.make_defined(scalar)

abort "P-256 variable-base multiplication diverged from the public run" unless product == reference
abort "P-256 base-point multiplication diverged from the public run" unless base_product == base_reference

puts "P-256 constant-time check finished"
