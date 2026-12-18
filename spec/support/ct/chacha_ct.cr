# Constant-time check for ChaCha20-Poly1305, ctgrind style. The key is marked
# undefined to Valgrind's memcheck, so any conditional jump or memory index
# that depends on it is reported and fails the run:
#
#   crystal build --release -o /tmp/chacha-ct spec/support/ct/chacha_ct.cr
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/chacha-ct
#   valgrind --error-exitcode=1 --suppressions=spec/support/ct/valgrind.supp /tmp/chacha-ct --leaky   # must FAIL (self-test)
#
# Not a spec: plain `crystal spec` never runs it, and without Valgrind it just
# runs the operations once and prints a note.
#
# What is secret: the key, and on the encrypt side the plaintext. What stays
# public: the nonce and the sealed bytes, which travel in the clear. What is
# declassified and why: the tag comparison mask and the recovered plaintext,
# once the operation is over.

require "../../../src/age-crystal"
require "./valgrind"

module Age::ChaCha20Poly1305
  # The decrypt data path for the constant-time check. The deliberate
  # "authentication tag mismatch" raise branches on the comparison result,
  # whose outcome reaches the caller through `Age::Error` anyway; the check
  # returns the comparison mask instead of raising on it, so the Poly1305
  # verification and the ChaCha20 keystream run with the key marked secret and
  # nothing branches on the tag comparison.
  def self.ct_decrypt(key : Bytes, nonce : Bytes, sealed : Bytes, dst : Bytes) : UInt8
    check_params(key, nonce)
    ct_len = sealed.size - TAG_SIZE
    raise Age::Error.new("Output buffer too small for ChaCha20-Poly1305 plaintext") if dst.size < ct_len

    state = state_words(key, nonce)
    block0 = uninitialized UInt8[BLOCK_SIZE]
    begin
      chacha20_block(state, 0_u32, block0.to_unsafe)

      expected = uninitialized UInt8[TAG_SIZE]
      aead_tag(block0.to_unsafe, sealed, ct_len, expected.to_unsafe)
      tag = Slice.new(sealed.to_unsafe + ct_len, TAG_SIZE)
      mask = Age::ConstantTime.eq_mask(Slice.new(expected.to_unsafe, TAG_SIZE), tag)

      chacha20_xor(state, 1_u32, sealed, 0, dst, 0, ct_len)
      mask
    ensure
      Secure.zeroize(block0.to_slice)
      Secure.zeroize(state.to_slice)
    end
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

key = filled(32, 1_u8)
nonce = filled(12, 2_u8)
plaintext = filled(200, 3_u8)
sealed = Age::ChaCha20Poly1305.encrypt(key, nonce, plaintext)

# Decrypt side: key secret, ciphertext and tag public, plaintext the output.
dst = Bytes.new(plaintext.size)
mask_out = Bytes.new(1)
Valgrind.make_undefined(key)
mask_out[0] = Age::ChaCha20Poly1305.ct_decrypt(key, nonce, sealed, dst)
Valgrind.make_defined(mask_out)
Valgrind.make_defined(dst)
Valgrind.make_defined(key)
abort "ChaCha20-Poly1305 rejected its own ciphertext" unless mask_out[0] == 0xff_u8
abort "ChaCha20-Poly1305 decrypt produced the wrong plaintext" unless dst == plaintext

# A corrupted tag must compare without leaking where it differs.
corrupt = sealed.dup
corrupt[corrupt.size - 1] ^= 0x01_u8
Valgrind.make_undefined(key)
mask_out[0] = Age::ChaCha20Poly1305.ct_decrypt(key, nonce, corrupt, dst)
Valgrind.make_defined(mask_out)
Valgrind.make_defined(dst)
Valgrind.make_defined(key)
abort "ChaCha20-Poly1305 accepted a corrupted tag" unless mask_out[0] == 0x00_u8

# Encrypt side: secret key and secret plaintext through the AEAD framing.
secret = filled(200, 9_u8)
key2 = filled(32, 8_u8)
reference = Age::ChaCha20Poly1305.encrypt(key2, nonce, secret)
Valgrind.make_undefined(key2)
Valgrind.make_undefined(secret)
ciphertext = Age::ChaCha20Poly1305.encrypt(key2, nonce, secret)
Valgrind.make_defined(ciphertext)
Valgrind.make_defined(key2)
Valgrind.make_defined(secret)
abort "ChaCha20-Poly1305 encrypt diverged from the public run" unless ciphertext == reference

puts "ChaCha20-Poly1305 constant-time check finished"
