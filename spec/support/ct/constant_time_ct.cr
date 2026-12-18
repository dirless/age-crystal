# Constant-time check for `Age::ConstantTime.eq` and `eq_mask`, ctgrind style.
# Both slices are marked undefined to Valgrind's memcheck, so any conditional
# jump or memory index that depends on their contents is reported and fails the
# run:
#
#   crystal build --release -o /tmp/constant-time-ct spec/support/ct/constant_time_ct.cr
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/constant-time-ct
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/constant-time-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: both inputs (a tag and the value it is checked against are
# both sensitive once the attacker chooses either). What is declassified and
# why: the comparison results, which the caller is allowed to act on; they are
# copied into a buffer and defined there before anything branches on them.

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

# The results land in a buffer that is declassified before anything reads
# them, since acting on the comparison outcome is the caller's business.
result = Bytes.new(2)

a = filled(32, 1_u8)
b = a.dup
Valgrind.make_undefined(a)
Valgrind.make_undefined(b)
result[0] = Age::ConstantTime.eq_mask(a, b)
result[1] = Age::ConstantTime.eq(a, b).to_unsafe.to_u8!
Valgrind.make_defined(result)
Valgrind.make_defined(a)
Valgrind.make_defined(b)
abort "ConstantTime.eq_mask did not report equal slices" unless result[0] == 0xff_u8
abort "ConstantTime.eq did not report equal slices" unless result[1] == 1_u8

# Slices that differ in one byte, which must not short-circuit at the
# difference, no matter where it sits.
b = a.dup
b[5] ^= 0x01_u8
Valgrind.make_undefined(a)
Valgrind.make_undefined(b)
result[0] = Age::ConstantTime.eq_mask(a, b)
result[1] = Age::ConstantTime.eq(a, b).to_unsafe.to_u8!
Valgrind.make_defined(result)
Valgrind.make_defined(a)
Valgrind.make_defined(b)
abort "ConstantTime.eq_mask did not report different slices" unless result[0] == 0x00_u8
abort "ConstantTime.eq did not report different slices" unless result[1] == 0_u8
puts "ConstantTime.eq constant-time check finished"
