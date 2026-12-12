module Age
  # Byte comparisons that never short-circuit on the first difference.
  # Use these for MACs, tags, and anything else an attacker can time.
  #
  # Every secret-derived comparison in this shard goes through here: the header
  # MAC check in `Age.decrypt` and ChaCha20-Poly1305 tag verification. The
  # remaining raw `==` calls in the source compare lengths, stanza type strings,
  # HRPs, and public key encodings, all of which are public or fixed by the
  # format, so their timing reveals nothing an attacker does not already have.
  # Adding a new tag or MAC check means adding a call to `eq`; do not compare
  # secret-derived bytes with `==`.
  #
  # The length check below is deliberately not constant time: lengths are not
  # secret, and comparing them first keeps the loop bounds equal.
  module ConstantTime
    def self.eq(a : Bytes, b : Bytes) : Bool
      eq_mask(a, b) != 0_u8
    end

    # Like `eq`, but returns 0xFF when the slices are equal and 0x00 when they
    # differ, computed arithmetically so the result can select between two
    # values without a branch. This is the only comparison loop; `eq` is built
    # on it.
    def self.eq_mask(a : Bytes, b : Bytes) : UInt8
      return 0_u8 unless a.size == b.size
      diff = 0_u8
      a.size.times { |i| diff |= a[i] ^ b[i] }
      # diff == 0 wraps (diff - 1) to 0xFFFFFFFF, whose bits 8..15 are set;
      # any other diff in 1..255 leaves them clear.
      ((diff.to_u32 &- 1_u32) >> 8).to_u8!
    end
  end
end
