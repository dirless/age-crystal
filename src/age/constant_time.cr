module Age
  # Byte comparisons that never short-circuit on the first difference.
  # Use these for MACs, tags, and anything else an attacker can time.
  module ConstantTime
    def self.eq(a : Bytes, b : Bytes) : Bool
      return false unless a.size == b.size
      diff = 0_u8
      a.size.times { |i| diff |= a[i] ^ b[i] }
      diff == 0
    end
  end
end
