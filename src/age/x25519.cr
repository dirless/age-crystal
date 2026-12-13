# Pure Crystal X25519 key exchange on Curve25519 (RFC 7748).
#
# Field arithmetic is five 51-bit limbs held in UInt64 with UInt128 products
# (radix 2^51). Every field operation is branch-free and allocation-free, so
# the Montgomery ladder runs in constant time with respect to the scalar and
# never touches the heap. The earlier BigInt version leaked the scalar through
# the timing and allocation pattern of its multiplications and mod reductions;
# that is why this file does its own limb arithmetic.

require "./secure"

module Age
  module X25519
    # 2^51 - 1: keeps a limb below the radix.
    private MASK51     =  0x7FFFFFFFFFFFF_u64
    private MASK51_128 = 0x7FFFFFFFFFFFF_u128

    # 2p limb by limb: p = 2^255 - 19 is (2^51 - 19) + sum(2^51 - 1) * 2^(51i),
    # so 2p is (2^52 - 38) + sum(2^52 - 2) * 2^(51i). Subtracting operates
    # modulo this, then carries bring the result back below 2^255.
    private TWO_P_0 = (1_u64 << 52) - 38
    private TWO_P_N = (1_u64 << 52) - 2

    # Field element: five limbs, little endian, limb i is the coefficient of
    # 2^(51 * i). fe_carry keeps every limb but the first below 2^51 and may
    # leave the first up to 19 above 2^51. fe_add and fe_sub skip that carry
    # and leave every limb below 2^53, which fe_mul and fe_sq accept; fe_tobytes
    # reduces exactly.
    private alias Fe = StaticArray(UInt64, 5)

    # u-coordinate of the Curve25519 base point, 9 as 32 little-endian bytes.
    # Private and a StaticArray, so no shared mutable buffer is reachable:
    # public_from_private copies it to the stack.
    private BASE_U = StaticArray(UInt8, 32).new { |i| i == 0 ? 9_u8 : 0_u8 }

    # Field elements 1 and 0 as limb tuples, shared instead of repeated as
    # literals.
    private ONE  = StaticArray[1_u64, 0_u64, 0_u64, 0_u64, 0_u64]
    private ZERO = StaticArray[0_u64, 0_u64, 0_u64, 0_u64, 0_u64]

    # Load 8 little-endian bytes at offset. The bytes are assembled by hand so
    # a caller can pass an unaligned view: a typed 64-bit load would attach an
    # alignment assumption the input does not make.
    @[AlwaysInline]
    private def self.load64(s : Bytes, offset : Int32) : UInt64
      p = s.to_unsafe + offset
      p[0].to_u64 | p[1].to_u64 << 8 | p[2].to_u64 << 16 | p[3].to_u64 << 24 |
        p[4].to_u64 << 32 | p[5].to_u64 << 40 | p[6].to_u64 << 48 | p[7].to_u64 << 56
    end

    @[AlwaysInline]
    private def self.store64(value : UInt64, s : Bytes, offset : Int32) : Nil
      p = s.to_unsafe + offset
      8.times { |i| p[i] = (value >> (8 * i)).to_u8! }
    end

    # Decode 32 little-endian bytes into five 51-bit limbs. The limbs hold
    # 5 * 51 = 255 bits, so the top bit of the u-coordinate is dropped, which
    # is exactly the masking RFC 7748 section 5 asks for.
    private def self.fe_frombytes(s : Bytes) : Fe
      h0 = load64(s, 0) & MASK51
      h1 = (load64(s, 6) >> 3) & MASK51
      h2 = (load64(s, 12) >> 6) & MASK51
      h3 = (load64(s, 19) >> 1) & MASK51
      h4 = (load64(s, 24) >> 12) & MASK51
      StaticArray[h0, h1, h2, h3, h4]
    end

    # Propagate carries so that limbs 1..4 are below 2^51. The carry out of
    # the top limb is folded back into limb 0 multiplied by 19, which is the
    # reduction 2^255 = 19 (mod p). Limb 0 can be left up to 19 above 2^51;
    # fe_frombytes accepts that, fe_mul and fe_tobytes tighten it further.
    @[AlwaysInline]
    private def self.fe_carry(h : Fe) : Fe
      h0 = h[0]
      h1 = h[1]
      h2 = h[2]
      h3 = h[3]
      h4 = h[4]

      c = h0 >> 51
      h0 &= MASK51
      h1 &+= c
      c = h1 >> 51
      h1 &= MASK51
      h2 &+= c
      c = h2 >> 51
      h2 &= MASK51
      h3 &+= c
      c = h3 >> 51
      h3 &= MASK51
      h4 &+= c
      c = h4 >> 51
      h4 &= MASK51
      h0 &+= c &* 19

      StaticArray[h0, h1, h2, h3, h4]
    end

    # Carry chain for products, which arrive as UInt128 accumulators. Doing the
    # shifts at double width keeps every limb inside 64 bits once it is masked.
    @[AlwaysInline]
    private def self.fe_carry_wide(h0 : UInt128, h1 : UInt128, h2 : UInt128, h3 : UInt128,
                                   h4 : UInt128) : Fe
      c = h0 >> 51
      h0 &= MASK51_128
      h1 &+= c
      c = h1 >> 51
      h1 &= MASK51_128
      h2 &+= c
      c = h2 >> 51
      h2 &= MASK51_128
      h3 &+= c
      c = h3 >> 51
      h3 &= MASK51_128
      h4 &+= c
      c = h4 >> 51
      h4 &= MASK51_128
      h0 &+= c &* 19

      # Fold the carry out of limb 0 once more, exactly as fe_carry would,
      # without the call.
      x0 = h0.to_u64!
      x1 = h1.to_u64!
      x2 = h2.to_u64!
      x3 = h3.to_u64!
      x4 = h4.to_u64!
      c = x0 >> 51
      x0 &= MASK51
      x1 &+= c
      c = x1 >> 51
      x1 &= MASK51
      x2 &+= c
      c = x2 >> 51
      x2 &= MASK51
      x3 &+= c
      c = x3 >> 51
      x3 &= MASK51
      x4 &+= c
      c = x4 >> 51
      x4 &= MASK51
      x0 &+= c &* 19
      StaticArray[x0, x1, x2, x3, x4]
    end

    @[AlwaysInline]
    private def self.fe_add(a : Fe, b : Fe) : Fe
      StaticArray[
        a[0] &+ b[0],
        a[1] &+ b[1],
        a[2] &+ b[2],
        a[3] &+ b[3],
        a[4] &+ b[4],
      ]
    end

    @[AlwaysInline]
    private def self.fe_sub(a : Fe, b : Fe) : Fe
      StaticArray[
        a[0] &+ TWO_P_0 &- b[0],
        a[1] &+ TWO_P_N &- b[1],
        a[2] &+ TWO_P_N &- b[2],
        a[3] &+ TWO_P_N &- b[3],
        a[4] &+ TWO_P_N &- b[4],
      ]
    end

    # Schoolbook product in radix 2^51. Coefficient 5 folds into coefficient 0
    # as 2^255 = 19, so the terms that wrap take a factor of 19.
    @[AlwaysInline]
    private def self.fe_mul(a : Fe, b : Fe) : Fe
      a0 = a[0].to_u128
      a1 = a[1].to_u128
      a2 = a[2].to_u128
      a3 = a[3].to_u128
      a4 = a[4].to_u128
      b0 = b[0].to_u128
      b1 = b[1].to_u128
      b2 = b[2].to_u128
      b3 = b[3].to_u128
      b4 = b[4].to_u128

      h0 = a0 &* b0 &+ (a1 &* b4 &+ a2 &* b3 &+ a3 &* b2 &+ a4 &* b1) &* 19
      h1 = a0 &* b1 &+ a1 &* b0 &+ (a2 &* b4 &+ a3 &* b3 &+ a4 &* b2) &* 19
      h2 = a0 &* b2 &+ a1 &* b1 &+ a2 &* b0 &+ (a3 &* b4 &+ a4 &* b3) &* 19
      h3 = a0 &* b3 &+ a1 &* b2 &+ a2 &* b1 &+ a3 &* b0 &+ a4 &* b4 &* 19
      h4 = a0 &* b4 &+ a1 &* b3 &+ a2 &* b2 &+ a3 &* b1 &+ a4 &* b0

      fe_carry_wide(h0, h1, h2, h3, h4)
    end

    # Squaring uses the doubled cross products: 15 multiplications instead of 25.
    @[AlwaysInline]
    private def self.fe_sq(a : Fe) : Fe
      a0 = a[0].to_u128
      a1 = a[1].to_u128
      a2 = a[2].to_u128
      a3 = a[3].to_u128
      a4 = a[4].to_u128

      h0 = a0 &* a0 &+ (a1 &* a4 &+ a2 &* a3) &* 38
      h1 = a0 &* a1 &* 2 &+ (a2 &* a4 &* 2 &+ a3 &* a3) &* 19
      h2 = a0 &* a2 &* 2 &+ a1 &* a1 &+ a3 &* a4 &* 38
      h3 = a0 &* a3 &* 2 &+ a1 &* a2 &* 2 &+ a4 &* a4 &* 19
      h4 = a0 &* a4 &* 2 &+ a1 &* a3 &* 2 &+ a2 &* a2

      fe_carry_wide(h0, h1, h2, h3, h4)
    end

    # Multiply by 121666, the ladder constant used as bb + 121666 * (aa - bb),
    # which equals aa + 121665 * (aa - bb) in the field and matches the ref10
    # ladder formulation.
    @[AlwaysInline]
    private def self.fe_mul121666(a : Fe) : Fe
      # 121666 is 17 bits, so a 51-bit limb can only be scaled at double width.
      m = 121666_u128
      fe_carry_wide(a[0].to_u128 &* m, a[1].to_u128 &* m, a[2].to_u128 &* m,
        a[3].to_u128 &* m, a[4].to_u128 &* m)
    end

    private def self.fe_sq_times(h : Fe, count : Int32) : Fe
      result = h
      count.times { result = fe_sq(result) }
      result
    end

    # a^(p-2) = a^-1 mod p, by the ref10 addition chain: 254 squarings and the
    # 11 documented multiplications. Iteration counts are public constants, so
    # the control flow does not depend on the value being inverted.
    private def self.fe_invert(z : Fe) : Fe
      z2 = fe_sq(z)           # 2
      z8 = fe_sq_times(z2, 2) # 8
      z9 = fe_mul(z8, z)      # 9
      z11 = fe_mul(z9, z2)    # 11
      z22 = fe_sq(z11)        # 22
      z_5_0 = fe_mul(z22, z9) # 2^5 - 1
      z_10_0 = fe_mul(fe_sq_times(z_5_0, 5), z_5_0)
      z_20_0 = fe_mul(fe_sq_times(z_10_0, 10), z_10_0)
      z_40_0 = fe_mul(fe_sq_times(z_20_0, 20), z_20_0)
      z_50_0 = fe_mul(fe_sq_times(z_40_0, 10), z_10_0)
      z_100_0 = fe_mul(fe_sq_times(z_50_0, 50), z_50_0)
      z_200_0 = fe_mul(fe_sq_times(z_100_0, 100), z_100_0)
      z_250_0 = fe_mul(fe_sq_times(z_200_0, 50), z_50_0)
      z_255_5 = fe_sq_times(z_250_0, 5)
      fe_mul(z_255_5, z11) # 2^255 - 21 = p - 2
    end

    # z^((p-5)/8) = z^(2^252 - 3), the ref10 chain that extends fe_invert's
    # prefix; used for the square root test in the Edwards point check.
    private def self.fe_pow22523(z : Fe) : Fe
      z2 = fe_sq(z)
      z9 = fe_mul(fe_sq_times(z2, 2), z)
      z11 = fe_mul(z9, z2)
      z_5_0 = fe_mul(fe_sq(z11), z9)
      z_10_0 = fe_mul(fe_sq_times(z_5_0, 5), z_5_0)
      z_20_0 = fe_mul(fe_sq_times(z_10_0, 10), z_10_0)
      z_40_0 = fe_mul(fe_sq_times(z_20_0, 20), z_20_0)
      z_50_0 = fe_mul(fe_sq_times(z_40_0, 10), z_10_0)
      z_100_0 = fe_mul(fe_sq_times(z_50_0, 50), z_50_0)
      z_200_0 = fe_mul(fe_sq_times(z_100_0, 100), z_100_0)
      z_250_0 = fe_mul(fe_sq_times(z_200_0, 50), z_50_0)
      fe_mul(fe_sq_times(z_250_0, 2), z) # 2^252 - 3
    end

    # Edwards d = -121665/121666 mod p, 32 little-endian bytes.
    private ED25519_D = StaticArray[
      0xa3_u8, 0x78_u8, 0x59_u8, 0x13_u8, 0xca_u8, 0x4d_u8, 0xeb_u8, 0x75_u8,
      0xab_u8, 0xd8_u8, 0x41_u8, 0x41_u8, 0x4d_u8, 0x0a_u8, 0x70_u8, 0x00_u8,
      0x98_u8, 0xe8_u8, 0x79_u8, 0x77_u8, 0x79_u8, 0x40_u8, 0xc7_u8, 0x8c_u8,
      0x73_u8, 0xfe_u8, 0x6f_u8, 0x2b_u8, 0xee_u8, 0x6c_u8, 0x03_u8, 0x52_u8,
    ]

    # True when (y^2 - 1) / (d y^2 + 1) is a square, i.e. some x makes (x, y) a
    # point on -x^2 + y^2 = 1 + d x^2 y^2. With r = u v^3 (u v^7)^((p-5)/8),
    # v r^2 is u or -u exactly when u/v is a square.
    private def self.ed25519_on_curve?(y : Fe) : Bool
      d = ED25519_D
      y2 = fe_sq(y)
      u = fe_carry(fe_sub(y2, ONE)) # tight limbs, so negating below cannot underflow
      v = fe_add(fe_mul(y2, fe_frombytes(d.to_slice)), ONE)
      v3 = fe_mul(fe_sq(v), v)
      v7 = fe_mul(fe_sq(v3), v)
      r = fe_mul(fe_mul(u, v3), fe_pow22523(fe_mul(u, v7)))
      check = fe_tobytes(fe_mul(v, fe_sq(r)))
      pos = fe_tobytes(u)
      neg = fe_tobytes(fe_sub(ZERO, u))
      check == pos || check == neg
    end

    # Serialise as 32 little-endian bytes, fully reduced modulo p. The final
    # subtraction is a masked select, not a branch: q is 1 when the value is at
    # least p, and adding 19 * q while dropping the carry past bit 254 is the
    # same as subtracting p.
    private def self.fe_tobytes(h : Fe) : Bytes
      t = fe_carry(fe_carry(h))
      h0 = t[0]
      h1 = t[1]
      h2 = t[2]
      h3 = t[3]
      h4 = t[4]

      q = (h0 &+ 19) >> 51
      q = (h1 &+ q) >> 51
      q = (h2 &+ q) >> 51
      q = (h3 &+ q) >> 51
      q = (h4 &+ q) >> 51

      h0 &+= 19 &* q
      c = h0 >> 51
      h0 &= MASK51
      h1 &+= c
      c = h1 >> 51
      h1 &= MASK51
      h2 &+= c
      c = h2 >> 51
      h2 &= MASK51
      h3 &+= c
      c = h3 >> 51
      h3 &= MASK51
      h4 &+= c
      h4 &= MASK51

      bytes = Bytes.new(32)
      store64(h0 | (h1 << 51), bytes, 0)
      store64((h1 >> 13) | (h2 << 38), bytes, 8)
      store64((h2 >> 26) | (h3 << 25), bytes, 16)
      store64((h3 >> 39) | (h4 << 12), bytes, 24)
      bytes
    end

    # Exchange a and b in place when swap is 1, leave them alone when it is 0.
    # mask is all ones or all zeros, so the swap is two XORs per limb with no
    # branch, and the pointers avoid returning two field elements by value.
    @[AlwaysInline]
    private def self.fe_cswap!(a : Pointer(Fe), b : Pointer(Fe), swap : UInt64) : Nil
      mask = 0_u64 &- swap
      pa = Pointer(UInt64).new(a.address)
      pb = Pointer(UInt64).new(b.address)
      j = 0
      while j < 5
        t = (pa[j] ^ pb[j]) & mask
        pa[j] ^= t
        pb[j] ^= t
        j += 1
      end
      nil
    end

    # Clamp the scalar per RFC 7748 section 5 into a caller-provided buffer, so
    # the copy that gets mutated never has to be allocated.
    private def self.clamp(k : Bytes, dst : Bytes) : Nil
      k.copy_to(dst)
      dst[0] &= 248_u8
      dst[31] &= 127_u8
      dst[31] |= 64_u8
    end

    # Montgomery ladder scalar multiplication (RFC 7748 section 5): 255 bits,
    # most significant first, with the conditional swap folded into the loop.
    def self.scalarmult(k_bytes : Bytes, u_bytes : Bytes) : Bytes
      # The ladder reads exactly 32 bytes of each input; reject any other size
      # instead of reading past the end or silently truncating.
      raise Age::Error.new("X25519 scalar must be 32 bytes") unless k_bytes.size == 32
      raise Age::Error.new("X25519 public key must be 32 bytes") unless u_bytes.size == 32
      k = StaticArray(UInt8, 32).new(0_u8)
      begin
        clamp(k_bytes, k.to_slice)
        x1 = fe_frombytes(u_bytes)
        x2 = ONE
        z2 = ZERO
        x3 = x1
        z3 = ONE
        swap = 0_u64
        kp = k.to_unsafe

        # Bits 255 down to 0, one clamped byte at a time. Bit 255 is always 0
        # after clamping, and a leading zero bit leaves the ladder state alone,
        # so this is the same as the RFC's 254.downto(0).
        byte_index = 31
        while byte_index >= 0
          byte = kp[byte_index]
          shift = 7
          while shift >= 0
            k_t = ((byte >> shift) & 1).to_u64
            swap ^= k_t
            fe_cswap!(pointerof(x2), pointerof(x3), swap)
            fe_cswap!(pointerof(z2), pointerof(z3), swap)
            swap = k_t

            a = fe_add(x2, z2)
            aa = fe_sq(a)
            b = fe_sub(x2, z2)
            bb = fe_sq(b)
            e = fe_sub(aa, bb)
            c = fe_add(x3, z3)
            d = fe_sub(x3, z3)
            da = fe_mul(d, a)
            cb = fe_mul(c, b)
            x3 = fe_sq(fe_add(da, cb))
            z3 = fe_mul(x1, fe_sq(fe_sub(da, cb)))
            x2 = fe_mul(aa, bb)
            z2 = fe_mul(e, fe_add(bb, fe_mul121666(e)))
            shift -= 1
          end
          byte_index -= 1
        end

        fe_cswap!(pointerof(x2), pointerof(x3), swap)
        fe_cswap!(pointerof(z2), pointerof(z3), swap)

        fe_tobytes(fe_mul(x2, fe_invert(z2)))
      ensure
        # The clamped scalar is a private key in the clear; drop it before this
        # frame is reused, on the exception path too.
        Secure.zeroize(k.to_slice)
      end
    end

    def self.generate_keypair : {Bytes, Bytes}
      private_key = Random::Secure.random_bytes(32)
      {private_key, public_from_private(private_key)}
    end

    def self.public_from_private(private_key : Bytes) : Bytes
      base = BASE_U # StaticArray copy on the stack, never shared
      scalarmult(private_key, base.to_slice)
    end

    # Converts a 32-byte Ed25519 public key (compressed y, little endian, with the
    # sign of x in the top bit) to its X25519 counterpart on the same curve:
    # u = (1 + y) / (1 - y) mod p.
    #
    # A recipient public key is public, so this is not a secret-dependent path and
    # does not need to be constant time. It stays branch-light anyway because the
    # field arithmetic is, and there is no reason to make an exception.
    def self.montgomery_from_ed25519(y_bytes : Bytes) : Bytes
      raise Age::Error.new("Invalid Ed25519 public key: expected 32 bytes") unless y_bytes.size == 32

      y = StaticArray(UInt8, 32).new(0_u8)
      y_bytes.copy_to(y.to_slice)
      y[31] &= 0x7f_u8

      y_fe = fe_frombytes(y.to_slice)
      reduced = fe_tobytes(y_fe)

      # The limb round trip is the identity only below p, so any difference means
      # y >= p. reduced also holds the canonical encoding the next check needs.
      mismatch = 0_u8
      32.times { |i| mismatch |= reduced[i] ^ y[i] }
      raise Age::Error.new("Invalid Ed25519 public key: y out of range") unless mismatch == 0

      # y is canonical here, so 1 - y is zero exactly when y is 1, which is the
      # one input where the map to Montgomery form is undefined.
      degenerate = 1_u8 ^ reduced[0]
      31.times { |i| degenerate |= reduced[i + 1] }
      raise Age::Error.new("Invalid Ed25519 public key: degenerate point") if degenerate == 0

      # Go's edwards25519 SetBytes (used by agessh) rejects a y with no x on
      # the curve, so a corrupted key fails here instead of yielding a recipient
      # nobody can decrypt to.
      unless ed25519_on_curve?(y_fe)
        raise Age::Error.new("Invalid Ed25519 public key: not a point on the curve")
      end

      fe_tobytes(fe_mul(fe_add(ONE, y_fe), fe_invert(fe_sub(ONE, y_fe))))
    end

    def self.shared_secret(private_key : Bytes, peer_public_key : Bytes) : Bytes
      result = scalarmult(private_key, peer_public_key)
      # OR every byte so the time does not depend on where the first non-zero
      # byte sits, then branch once.
      acc = 0_u8
      result.each { |b| acc |= b }
      raise Age::LowOrderError.new("X25519 produced all-zero shared secret (low-order point)") if acc == 0
      result
    end
  end
end
