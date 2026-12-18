# Pure Crystal NIST P-256 (secp256r1) arithmetic: field, group and ECDH.
#
# Field arithmetic is four 64-bit limbs in Montgomery form (R = 2^256), with
# UInt128 products and a CIOS Montgomery multiplication. p = 2^256 - 2^224 +
# 2^192 + 2^96 - 1 has p mod 2^64 = -1, so the Montgomery constant n0' is 1
# and the reduction multiplier is simply the low limb of the accumulator.
#
# Points are held in homogeneous projective coordinates (X : Y : Z) with the
# identity at (0 : 1 : 0). Addition is the exception-free formula from
# Renes, Costello and Batina, "Complete addition formulas for prime order
# elliptic curves" (EUROCRYPT 2016), Algorithm 4, which is the a = -3 case, and
# doubling uses Algorithm 6 from the same paper. Both are complete: they handle
# distinct points, doubling, the identity, and P + (-P), so scalar
# multiplication needs no special cases and no branch ever depends on the
# scalar.
#
# The public interface mirrors Age::X25519 so the two read as siblings:
# `generate_keypair`, `public_from_private` and `shared_secret`, plus
# `compress` / `decompress` for the SEC 1 point encodings the age p256tag
# recipient uses.
#
# Private keys are 32-byte big-endian scalars in [1, n-1]. Public keys are
# 33-byte SEC 1 compressed points (0x02/0x03 || X) or 65-byte uncompressed
# points (0x04 || X || Y); both are accepted on input, and an invalid encoding,
# a coordinate that is not reduced, a point off the curve, and the point at
# infinity all raise Age::Error.

require "./secure"

module Age
  module P256
    # p = 2^256 - 2^224 + 2^192 + 2^96 - 1, little-endian limbs.
    P = StaticArray[
      0xffffffffffffffff_u64,
      0x00000000ffffffff_u64,
      0x0000000000000000_u64,
      0xffffffff00000001_u64,
    ]

    # Group order n (FIPS 186-4, D.1.2), little-endian limbs.
    N = StaticArray[
      0xf3b9cac2fc632551_u64,
      0xbce6faada7179e84_u64,
      0xffffffffffffffff_u64,
      0xffffffff00000000_u64,
    ]

    # Curve coefficient b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f
    # 63bce3c3e27d2604b in Montgomery form.
    B = StaticArray[
      0xd89cdf6229c4bddf_u64,
      0xacf005cd78843090_u64,
      0xe5a220abf7212ed6_u64,
      0xdc30061d04874834_u64,
    ]
    # R^2 mod p, used to move a canonical value into Montgomery form.
    R2 = StaticArray[
      0x0000000000000003_u64,
      0xfffffffbffffffff_u64,
      0xfffffffffffffffe_u64,
      0x00000004fffffffd_u64,
    ]

    # 1 in Montgomery form, that is R mod p.
    ONE_MONT = StaticArray[
      0x0000000000000001_u64,
      0xffffffff00000000_u64,
      0xffffffffffffffff_u64,
      0x00000000fffffffe_u64,
    ]

    ZERO = StaticArray[0_u64, 0_u64, 0_u64, 0_u64]

    # Base point G (FIPS 186-4, D.1.2), in Montgomery form.
    GX = StaticArray[
      0x79e730d418a9143c_u64,
      0x75ba95fc5fedb601_u64,
      0x79fb732b77622510_u64,
      0x18905f76a53755c6_u64,
    ]
    GY = StaticArray[
      0xddf25357ce95560a_u64,
      0x8b4ab8e4ba19e45c_u64,
      0xd2e88688dd21f325_u64,
      0x8571ff1825885d85_u64,
    ]

    # (p + 1) / 4: since p = 3 mod 4, y = (x^3 - 3x + b)^((p+1)/4) is a square
    # root of x^3 - 3x + b when one exists, which is how a compressed point is
    # decompressed.
    SQRT_EXPONENT = StaticArray[
      0x0000000000000000_u64,
      0x0000000040000000_u64,
      0x4000000000000000_u64,
      0x3fffffffc0000000_u64,
    ]

    # A field element: four 64-bit little-endian limbs, always reduced but not
    # necessarily in Montgomery form (the helpers say which).
    alias Fe = StaticArray(UInt64, 4)

    # A point in homogeneous projective coordinates. Z = 0 is the identity.
    struct Point
      getter x : Fe
      getter y : Fe
      getter z : Fe

      def initialize(@x : Fe, @y : Fe, @z : Fe)
      end
    end

    # The identity (0 : 1 : 0) and the base point.
    private INFINITY = Point.new(ZERO, ONE_MONT, ZERO)
    private BASE     = Point.new(GX, GY, ONE_MONT)

    # ==================== field arithmetic ====================

    # Reduce a five-limb value below 2p to fewer than p. The subtraction and
    # the choice between the difference and the original are done with masks,
    # so no branch depends on the value. The carry chain is written out with
    # limb locals so the loops index no StaticArray at run time.
    @[AlwaysInline]
    private def self.reduce(value : StaticArray(UInt64, 5)) : Fe
      v0 = value[0]
      v1 = value[1]
      v2 = value[2]
      v3 = value[3]
      v4 = value[4]

      d0 = v0.to_u128 &- P[0].to_u128
      b0 = (d0 >> 64).to_u64 & 1_u64
      d1 = v1.to_u128 &- P[1].to_u128 &- b0.to_u128
      b1 = (d1 >> 64).to_u64 & 1_u64
      d2 = v2.to_u128 &- P[2].to_u128 &- b1.to_u128
      b2 = (d2 >> 64).to_u64 & 1_u64
      d3 = v3.to_u128 &- P[3].to_u128 &- b2.to_u128
      b3 = (d3 >> 64).to_u64 & 1_u64
      d4 = v4.to_u128 &- b3.to_u128
      b4 = (d4 >> 64).to_u64 & 1_u64

      # b4 is 0 exactly when value >= p, in which case the difference is value - p.
      mask = 0_u64 &- (1_u64 &- b4)
      StaticArray[
        (d0.to_u64! & mask) | (v0 & ~mask),
        (d1.to_u64! & mask) | (v1 & ~mask),
        (d2.to_u64! & mask) | (v2 & ~mask),
        (d3.to_u64! & mask) | (v3 & ~mask),
      ]
    end

    @[AlwaysInline]
    private def self.fe_add(a : Fe, b : Fe) : Fe
      s0 = a[0].to_u128 &+ b[0].to_u128
      s1 = a[1].to_u128 &+ b[1].to_u128 &+ (s0 >> 64)
      s2 = a[2].to_u128 &+ b[2].to_u128 &+ (s1 >> 64)
      s3 = a[3].to_u128 &+ b[3].to_u128 &+ (s2 >> 64)
      reduce(StaticArray[
        s0.to_u64!, s1.to_u64!, s2.to_u64!, s3.to_u64!, (s3 >> 64).to_u64!,
      ])
    end

    @[AlwaysInline]
    private def self.fe_sub(a : Fe, b : Fe) : Fe
      d0 = a[0].to_u128 &- b[0].to_u128
      b0 = (d0 >> 64).to_u64 & 1_u64
      d1 = a[1].to_u128 &- b[1].to_u128 &- b0.to_u128
      b1 = (d1 >> 64).to_u64 & 1_u64
      d2 = a[2].to_u128 &- b[2].to_u128 &- b1.to_u128
      b2 = (d2 >> 64).to_u64 & 1_u64
      d3 = a[3].to_u128 &- b[3].to_u128 &- b2.to_u128
      b3 = (d3 >> 64).to_u64 & 1_u64

      # When the subtraction borrowed, add p back so the result is in [0, p).
      mask = 0_u64 &- b3
      r0 = d0.to_u64!.to_u128 &+ (P[0] & mask).to_u128
      r1 = d1.to_u64!.to_u128 &+ (P[1] & mask).to_u128 &+ (r0 >> 64)
      r2 = d2.to_u64!.to_u128 &+ (P[2] & mask).to_u128 &+ (r1 >> 64)
      r3 = d3.to_u64!.to_u128 &+ (P[3] & mask).to_u128 &+ (r2 >> 64)
      StaticArray[r0.to_u64!, r1.to_u64!, r2.to_u64!, r3.to_u64!]
    end

    # Montgomery multiplication, CIOS (Koc et al., "Analyzing and comparing
    # Montgomery multiplication algorithms"). n0' = 1 for p256, so the
    # reduction multiplier is the low limb of the accumulator.
    @[AlwaysInline]
    private def self.fe_mul(a : Fe, b : Fe) : Fe
      t = StaticArray(UInt64, 6).new(0_u64)
      tp = t.to_unsafe
      ap = a.to_unsafe
      bp = b.to_unsafe

      i = 0
      while i < 4
        carry = 0_u64
        bi = bp[i]
        j = 0
        while j < 4
          acc = tp[j].to_u128 + ap[j].to_u128 * bi.to_u128 + carry.to_u128
          tp[j] = acc.to_u64!
          carry = (acc >> 64).to_u64!
          j += 1
        end
        acc = tp[4].to_u128 + carry.to_u128
        tp[4] = acc.to_u64!
        tp[5] = (acc >> 64).to_u64!

        multiplier = tp[0]
        acc = tp[0].to_u128 + multiplier.to_u128 * P[0].to_u128
        carry = (acc >> 64).to_u64!
        j = 1
        while j < 4
          acc = tp[j].to_u128 + multiplier.to_u128 * P[j].to_u128 + carry.to_u128
          tp[j - 1] = acc.to_u64!
          carry = (acc >> 64).to_u64!
          j += 1
        end
        acc = tp[4].to_u128 + carry.to_u128
        tp[3] = acc.to_u64!
        tp[4] = tp[5] &+ (acc >> 64).to_u64!
        i += 1
      end

      reduce(StaticArray[tp[0], tp[1], tp[2], tp[3], tp[4]])
    end

    # Return *b* when *mask* is all ones and *a* when it is zero.
    @[AlwaysInline]
    private def self.fe_select(a : Fe, b : Fe, mask : UInt64) : Fe
      StaticArray[
        (a[0] & ~mask) | (b[0] & mask),
        (a[1] & ~mask) | (b[1] & mask),
        (a[2] & ~mask) | (b[2] & mask),
        (a[3] & ~mask) | (b[3] & mask),
      ]
    end

    # Comparison of two reduced field elements, without early exit.
    @[AlwaysInline]
    private def self.fe_eq(a : Fe, b : Fe) : Bool
      ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3])) == 0
    end

    @[AlwaysInline]
    private def self.fe_zero?(a : Fe) : Bool
      (a[0] | a[1] | a[2] | a[3]) == 0
    end

    # Bits of a 256-bit constant, most significant first, for the fixed
    # exponentiation below.
    private def self.bits_of(limbs : Fe) : StaticArray(UInt8, 256)
      bits = StaticArray(UInt8, 256).new(0_u8)
      256.times do |i|
        position = 255 - i
        bits[i] = ((limbs[position // 64] >> (position % 64)) & 1_u64).to_u8!
      end
      bits
    end

    P_MINUS_TWO = StaticArray[
      P[0] &- 2_u64,
      P[1],
      P[2],
      P[3],
    ]

    # p - 2, whose exponentiation is the field inverse (Fermat).
    private P_MINUS_TWO_BITS = bits_of(P_MINUS_TWO)

    # (p + 1) / 4, whose exponentiation is a square root for p = 3 mod 4.
    private SQRT_EXPONENT_BITS = bits_of(SQRT_EXPONENT)

    # Fixed-exponent exponentiation. Both exponents are public constants, so
    # the multiply can be skipped on a zero bit: that branches only on the
    # exponent, never on the (possibly secret) base.
    private def self.fe_pow(base : Fe, bits : StaticArray(UInt8, 256)) : Fe
      result = ONE_MONT
      256.times do |i|
        result = fe_mul(result, result)
        result = fe_mul(result, base) if bits[i] == 1
      end
      result
    end

    private def self.fe_inv(a : Fe) : Fe
      fe_pow(a, P_MINUS_TWO_BITS)
    end

    # ==================== encoding ====================

    # Read 32 big-endian bytes into canonical limbs, without reducing.
    @[AlwaysInline]
    private def self.limbs_from_bytes(bytes : Bytes) : Fe
      StaticArray[
        IO::ByteFormat::BigEndian.decode(UInt64, bytes[24, 8]),
        IO::ByteFormat::BigEndian.decode(UInt64, bytes[16, 8]),
        IO::ByteFormat::BigEndian.decode(UInt64, bytes[8, 8]),
        IO::ByteFormat::BigEndian.decode(UInt64, bytes[0, 8]),
      ]
    end

    # Write canonical limbs as 32 big-endian bytes.
    @[AlwaysInline]
    private def self.limbs_to_bytes(limbs : Fe) : Bytes
      bytes = Bytes.new(32)
      IO::ByteFormat::BigEndian.encode(limbs[0], bytes[24, 8])
      IO::ByteFormat::BigEndian.encode(limbs[1], bytes[16, 8])
      IO::ByteFormat::BigEndian.encode(limbs[2], bytes[8, 8])
      IO::ByteFormat::BigEndian.encode(limbs[3], bytes[0, 8])
      bytes
    end

    # Compare two 256-bit values without an early exit. Walking from the least
    # significant limb upwards and letting the last difference win is the same
    # as letting the most significant difference decide, which is what a
    # lexicographic comparison of the big-endian encodings does.
    private def self.less_than?(a : Fe, b : Fe) : Bool
      less = false
      4.times do |i|
        equal = a[i] == b[i]
        less = equal ? less : a[i] < b[i]
      end
      less
    end

    # A canonical field element: less than p.
    private def self.fe_from_bytes(bytes : Bytes) : Fe
      raise Age::Error.new("P-256 coordinate must be 32 bytes") unless bytes.size == 32
      limbs = limbs_from_bytes(bytes)
      raise Age::Error.new("P-256 coordinate is not reduced") unless less_than?(limbs, P)
      limbs
    end

    # A canonical value moved into Montgomery form.
    private def self.fe_from_bytes_mont(bytes : Bytes) : Fe
      fe_mul(fe_from_bytes(bytes), R2)
    end

    # The Montgomery reduction of *value*, that is value * R^-1 mod p. This is
    # the reduction half of CIOS with b = 1, so three of the four outer
    # multiplication passes fe_mul would run are gone.
    @[AlwaysInline]
    private def self.from_mont(value : Fe) : Fe
      t = StaticArray(UInt64, 5).new(0_u64)
      tp = t.to_unsafe
      vp = value.to_unsafe
      tp[0] = vp[0]
      tp[1] = vp[1]
      tp[2] = vp[2]
      tp[3] = vp[3]

      i = 0
      while i < 4
        multiplier = tp[0]
        acc = tp[0].to_u128 + multiplier.to_u128 * P[0].to_u128
        carry = (acc >> 64).to_u64!
        j = 1
        while j < 4
          acc = tp[j].to_u128 + multiplier.to_u128 * P[j].to_u128 + carry.to_u128
          tp[j - 1] = acc.to_u64!
          carry = (acc >> 64).to_u64!
          j += 1
        end
        acc = tp[4].to_u128 + carry.to_u128
        tp[3] = acc.to_u64!
        tp[4] = (acc >> 64).to_u64!
        i += 1
      end

      reduce(StaticArray[tp[0], tp[1], tp[2], tp[3], tp[4]])
    end

    # Montgomery form back to canonical bytes.
    @[AlwaysInline]
    private def self.fe_to_bytes(value : Fe) : Bytes
      limbs_to_bytes(from_mont(value))
    end

    # The parity of the canonical form, which is the low bit of the reduced
    # value and needs no byte encoding.
    @[AlwaysInline]
    private def self.fe_parity(value : Fe) : UInt8
      (from_mont(value).to_unsafe[0] & 1_u64).to_u8!
    end

    # ==================== point arithmetic ====================

    # Complete addition for a = -3, Renes-Costello-Batina Algorithm 4. The
    # comments number the steps of that algorithm. It has no exceptional cases:
    # it returns the correct result for distinct points, for P = Q, for the
    # identity, and for P + (-P) (which comes out as the identity, Z = 0).
    private def self.point_add(p : Point, q : Point) : Point
      x1 = p.x
      y1 = p.y
      z1 = p.z
      x2 = q.x
      y2 = q.y
      z2 = q.z

      xx = fe_mul(x1, x2)                                                       # 1
      yy = fe_mul(y1, y2)                                                       # 2
      zz = fe_mul(z1, z2)                                                       # 3
      xy_pairs = fe_sub(fe_mul(fe_add(x1, y1), fe_add(x2, y2)), fe_add(xx, yy)) # 4-8
      yz_pairs = fe_sub(fe_mul(fe_add(y1, z1), fe_add(y2, z2)), fe_add(yy, zz)) # 9-13
      xz_pairs = fe_sub(fe_mul(fe_add(x1, z1), fe_add(x2, z2)), fe_add(xx, zz)) # 14-18

      bzz_part = fe_sub(xz_pairs, fe_mul(B, zz))               # 19, 20
      bzz3_part = fe_add(fe_add(bzz_part, bzz_part), bzz_part) # 21, 22
      yy_m_bzz3 = fe_sub(yy, bzz3_part)                        # 23
      yy_p_bzz3 = fe_add(yy, bzz3_part)                        # 24

      zz3 = fe_add(fe_add(zz, zz), zz)                         # 26, 27
      bxz_part = fe_sub(fe_mul(B, xz_pairs), fe_add(zz3, xx))  # 25, 28, 29
      bxz3_part = fe_add(fe_add(bxz_part, bxz_part), bxz_part) # 30, 31
      xx3_m_zz3 = fe_sub(fe_add(fe_add(xx, xx), xx), zz3)      # 32, 33, 34

      x3 = fe_sub(fe_mul(yy_p_bzz3, xy_pairs), fe_mul(yz_pairs, bxz3_part))   # 35, 39, 40
      y3 = fe_add(fe_mul(yy_p_bzz3, yy_m_bzz3), fe_mul(xx3_m_zz3, bxz3_part)) # 36, 37, 38
      z3 = fe_add(fe_mul(yy_m_bzz3, yz_pairs), fe_mul(xy_pairs, xx3_m_zz3))   # 41, 42, 43
      Point.new(x3, y3, z3)
    end

    # Complete doubling for a = -3, Renes-Costello-Batina Algorithm 6. Cheaper
    # than the addition above with p == q, and equally free of exceptions.
    private def self.point_double(p : Point) : Point
      x1 = p.x
      y1 = p.y
      z1 = p.z

      xx = fe_mul(x1, x1) # 1
      yy = fe_mul(y1, y1) # 2
      zz = fe_mul(z1, z1) # 3
      xy = fe_mul(x1, y1)
      xy2 = fe_add(xy, xy) # 4, 5
      xz = fe_mul(x1, z1)
      xz2 = fe_add(xz, xz) # 6, 7

      bzz_part = fe_sub(fe_mul(B, zz), xz2)                    # 8, 9
      bzz3_part = fe_add(fe_add(bzz_part, bzz_part), bzz_part) # 10, 11
      yy_m_bzz3 = fe_sub(yy, bzz3_part)                        # 12
      yy_p_bzz3 = fe_add(yy, bzz3_part)                        # 13
      y_frag = fe_mul(yy_p_bzz3, yy_m_bzz3)                    # 14
      x_frag = fe_mul(yy_m_bzz3, xy2)                          # 15

      zz3 = fe_add(fe_add(zz, zz), zz)                            # 16, 17
      bxz2_part = fe_sub(fe_mul(B, xz2), fe_add(zz3, xx))         # 18, 19, 20
      bxz6_part = fe_add(fe_add(bxz2_part, bxz2_part), bxz2_part) # 21, 22
      xx3_m_zz3 = fe_sub(fe_add(fe_add(xx, xx), xx), zz3)         # 23, 24, 25

      y3 = fe_add(y_frag, fe_mul(xx3_m_zz3, bxz6_part)) # 26, 27
      yz = fe_mul(y1, z1)
      yz2 = fe_add(yz, yz)                        # 28, 29
      x3 = fe_sub(x_frag, fe_mul(bxz6_part, yz2)) # 30, 31
      z3 = fe_mul(yz2, yy)
      z3 = fe_add(z3, z3)
      z3 = fe_add(z3, z3) # 32, 33, 34
      Point.new(x3, y3, z3)
    end

    # Return *b* when *bit* is 1, *a* when it is 0.
    private def self.point_select(a : Point, b : Point, bit : UInt8) : Point
      mask = 0_u64 &- bit.to_u64
      slot = mask
      Atomic::Ops.store(pointerof(slot), mask, :monotonic, true)
      mask = Atomic::Ops.load(pointerof(slot), :monotonic, true)
      Point.new(fe_select(a.x, b.x, mask), fe_select(a.y, b.y, mask), fe_select(a.z, b.z, mask))
    end

    # Scalar multiplication with a constant-time 4-bit fixed window. The scalar
    # is a 32-byte big-endian integer. Every one of the 64 windows runs four
    # doublings and one addition, and the digit lookup scans all 16 precomputed
    # points through a mask, so no group operation or table index depends on
    # the scalar.
    private def self.point_multiply(point : Point, scalar : Bytes) : Point
      table = StaticArray(Point, 16).new(INFINITY)
      table[0] = INFINITY
      table[1] = point
      i = 2
      while i < 16
        table[i] = point_add(table[i - 1], point)
        i += 1
      end

      result = INFINITY
      window = 0
      while window < 64
        4.times { result = point_double(result) }

        byte = scalar[window >> 1]
        digit = (window & 1) == 0 ? (byte >> 4) : (byte & 0x0F_u8)

        selected = INFINITY
        candidate = 0
        while candidate < 16
          difference = candidate.to_u8! ^ digit
          keep = ((difference | (0_u8 &- difference)) >> 7) ^ 1_u8
          selected = point_select(selected, table[candidate], keep)
          candidate += 1
        end

        result = point_add(result, selected)
        window += 1
      end
      result
    end

    # A 4-bit comb over the fixed base point: for each of the 64 windows the 15
    # nonzero multiples of 16^j * G are precomputed, so a base-point scalar
    # multiplication is 64 complete additions and no doublings. The table is
    # built once on first use behind a mutex and is read-only afterwards.
    private COMB_WINDOWS = 64

    @@base_comb : Pointer(Point)?
    @@base_comb_mutex = Mutex.new

    private def self.base_comb : Pointer(Point)
      @@base_comb_mutex.synchronize do
        comb = @@base_comb
        comb ? comb : (@@base_comb = build_base_comb)
      end
    end

    private def self.build_base_comb : Pointer(Point)
      comb = Pointer(Point).malloc(COMB_WINDOWS * 16)
      power = BASE
      window = 0
      while window < COMB_WINDOWS
        offset = window * 16
        comb[offset] = INFINITY
        comb[offset + 1] = power
        digit = 2
        while digit < 16
          comb[offset + digit] = point_add(comb[offset + digit - 1], power)
          digit += 1
        end
        4.times { power = point_double(power) }
        window += 1
      end
      comb
    end

    # Scalar multiplication of the fixed base point through the comb. Every
    # window scans all 16 entries through a mask, so no table index depends on
    # the scalar.
    private def self.point_multiply_base(scalar : Bytes) : Point
      comb = base_comb
      result = INFINITY
      window = 0
      while window < COMB_WINDOWS
        # Window 0 is the least significant nibble, so the scalar bytes are
        # read from the end and the even windows take the low nibble.
        byte = scalar[31 - (window >> 1)]
        digit = (window & 1) == 0 ? (byte & 0x0F_u8) : (byte >> 4)

        selected = INFINITY
        candidate = 0
        offset = window * 16
        while candidate < 16
          difference = candidate.to_u8! ^ digit
          keep = ((difference | (0_u8 &- difference)) >> 7) ^ 1_u8
          selected = point_select(selected, comb[offset + candidate], keep)
          candidate += 1
        end

        result = point_add(result, selected)
        window += 1
      end
      result
    end

    # Convert to affine coordinates. Raises for the identity, which cannot be
    # serialised as a public key.
    private def self.to_affine(point : Point) : {Fe, Fe}
      raise Age::Error.new("P-256 point at infinity") if fe_zero?(point.z)
      z_inverse = fe_inv(point.z)
      {fe_mul(point.x, z_inverse), fe_mul(point.y, z_inverse)}
    end

    # The right hand side of the curve equation, x^3 - 3x + b.
    private def self.curve_rhs(x : Fe) : Fe
      x_squared = fe_mul(x, x)
      x_cubed = fe_mul(x_squared, x)
      three_x = fe_add(fe_add(x, x), x)
      fe_add(fe_sub(x_cubed, three_x), B)
    end

    # Parse a SEC 1 compressed (33-byte) or uncompressed (65-byte) point and
    # validate it: coordinates reduced, on the curve, not the identity.
    private def self.parse_point(bytes : Bytes) : Point
      case bytes.size
      when 33
        prefix = bytes[0]
        unless prefix == 0x02_u8 || prefix == 0x03_u8
          raise Age::Error.new("Invalid P-256 compressed point prefix")
        end
        x = fe_from_bytes_mont(bytes[1, 32])
        rhs = curve_rhs(x)
        y = fe_pow(rhs, SQRT_EXPONENT_BITS)
        unless fe_eq(fe_mul(y, y), rhs)
          raise Age::Error.new("Invalid P-256 compressed point: not on the curve")
        end
        # Pick the root whose canonical encoding has the prefix's parity.
        if fe_parity(y) != (prefix & 1_u8)
          y = fe_sub(ZERO, y)
        end
        Point.new(x, y, ONE_MONT)
      when 65
        unless bytes[0] == 0x04_u8
          raise Age::Error.new("Invalid P-256 uncompressed point prefix")
        end
        x = fe_from_bytes_mont(bytes[1, 32])
        y = fe_from_bytes_mont(bytes[33, 32])
        unless fe_eq(fe_mul(y, y), curve_rhs(x))
          raise Age::Error.new("Invalid P-256 point: not on the curve")
        end
        Point.new(x, y, ONE_MONT)
      else
        raise Age::Error.new("P-256 public key must be 33 or 65 bytes")
      end
    end

    # ==================== scalar handling ====================

    # True when *scalar* is 32 big-endian bytes encoding a value in [1, n - 1].
    #
    # Branch free over the value: a borrow chain computes `scalar - n` across
    # all four limbs (the final borrow is set exactly when scalar < n) and the
    # limbs are ORed for the non-zero test. Only the size, which is public,
    # returns early; callers branch once on the combined result, so the only
    # thing that depends on the scalar is whether it is valid.
    def self.scalar_in_range?(scalar : Bytes) : Bool
      return false unless scalar.size == 32
      limbs = limbs_from_bytes(scalar)
      borrow = 0_u64
      4.times do |i|
        a = limbs[i]
        b = N[i]
        diff = a &- b &- borrow
        borrow = ((~a & b) | ((~a | b) & diff)) >> 63
      end
      nonzero = ((limbs[0] | limbs[1] | limbs[2] | limbs[3]) != 0_u64)
      (nonzero.to_unsafe.to_u64! & borrow) == 1_u64
    end

    private def self.check_scalar(scalar : Bytes) : Nil
      unless scalar.size == 32
        raise Age::Error.new("P-256 private key must be 32 bytes")
      end
      unless scalar_in_range?(scalar)
        raise Age::Error.new("P-256 private key is out of range")
      end
    end

    # ==================== public interface ====================

    # Generate a random key pair. Returns {private key, compressed public key},
    # both fresh allocations owned by the caller.
    def self.generate_keypair : {Bytes, Bytes}
      loop do
        private_key = Random::Secure.random_bytes(32)
        next unless scalar_in_range?(private_key)
        return {private_key, public_from_private(private_key)}
      end
    end

    # The compressed SEC 1 public key for *private_key*.
    def self.public_from_private(private_key : Bytes) : Bytes
      check_scalar(private_key)
      point = point_multiply_base(private_key)
      x, y = to_affine(point)
      compressed = Bytes.new(33)
      compressed[0] = fe_parity(y) == 0 ? 0x02_u8 : 0x03_u8
      fe_to_bytes(x).copy_to(compressed + 1)
      compressed
    end

    # The uncompressed SEC 1 public key for *private_key*, built straight from
    # the affine coordinates of the base-point multiplication so the ephemeral
    # key in HPKE does not have to be decompressed again.
    def self.uncompressed_from_private(private_key : Bytes) : Bytes
      check_scalar(private_key)
      point = point_multiply_base(private_key)
      x, y = to_affine(point)
      uncompressed = Bytes.new(65)
      uncompressed[0] = 0x04_u8
      fe_to_bytes(x).copy_to(uncompressed + 1)
      fe_to_bytes(y).copy_to(uncompressed + 33)
      uncompressed
    end

    # Generate a key pair whose public half is uncompressed, for the HPKE
    # encapsulation key.
    def self.generate_keypair_uncompressed : {Bytes, Bytes}
      loop do
        private_key = Random::Secure.random_bytes(32)
        next unless scalar_in_range?(private_key)
        return {private_key, uncompressed_from_private(private_key)}
      end
    end

    # The x-coordinate of the ECDH product as 32 big-endian bytes, which is
    # the DH output DHKEM(P-256, HKDF-SHA256) feeds into its KDF.
    def self.shared_secret(private_key : Bytes, peer_public_key : Bytes) : Bytes
      check_scalar(private_key)
      peer = parse_point(peer_public_key)
      product = point_multiply(peer, private_key)
      begin
        raise Age::Error.new("P-256 shared secret is the point at infinity") if fe_zero?(product.z)

        x, y = to_affine(product)
        begin
          fe_to_bytes(x)
        ensure
          # The affine coordinates are the raw shared secret, so the stack
          # copies are wiped once they have been encoded. The returned Bytes is
          # the caller's.
          Secure.zeroize(x.to_slice)
          Secure.zeroize(y.to_slice)
        end
      ensure
        # The projective product is the same secret, wiped on every path
        # including the infinity error.
        Secure.zeroize(Slice.new(pointerof(product).as(UInt8*), sizeof(Point)))
      end
    end

    # Re-encode a public key as a 65-byte uncompressed SEC 1 point.
    def self.decompress(public_key : Bytes) : Bytes
      return public_key.dup if public_key.size == 65 && valid_uncompressed?(public_key)
      point = parse_point(public_key)
      x, y = to_affine(point)
      uncompressed = Bytes.new(65)
      uncompressed[0] = 0x04_u8
      fe_to_bytes(x).copy_to(uncompressed + 1)
      fe_to_bytes(y).copy_to(uncompressed + 33)
      uncompressed
    end

    # Re-encode a public key as a 33-byte compressed SEC 1 point.
    def self.compress(public_key : Bytes) : Bytes
      if public_key.size == 33
        return public_key.dup if valid_compressed?(public_key)
        raise Age::Error.new("Invalid P-256 compressed point")
      end
      point = parse_point(public_key)
      x, y = to_affine(point)
      compressed = Bytes.new(33)
      compressed[0] = fe_parity(y) == 0 ? 0x02_u8 : 0x03_u8
      fe_to_bytes(x).copy_to(compressed + 1)
      compressed
    end

    private def self.valid_uncompressed?(public_key : Bytes) : Bool
      parse_point(public_key)
      true
    rescue Age::Error
      false
    end

    private def self.valid_compressed?(public_key : Bytes) : Bool
      parse_point(public_key)
      true
    rescue Age::Error
      false
    end
  end
end
