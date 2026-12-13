require "./support/minitest_helper"
require "../src/age/p256"

# NIST P-256 test vectors.
#
# The key pairs and the ECDH output are from RFC 9180 Appendix A.5, which
# derives its keys with DeriveKeyPair; the public keys it publishes are the
# ground truth used here for `public_from_private`, and the shared secret is
# checked against an independent Python implementation of the same ECDH (which
# also agrees with `openssl pkeyutl -derive -peerkey`). The small multiples of
# the base point are the standard secp256r1 values (SEC 2, FIPS 186-4 D.1.2).
#
# Field elements are four 64-bit Montgomery limbs, so these literals also pin
# the field arithmetic: a wrong reduction changes every one of them.
P256_RFC_SK_R = "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b"

P256_RFC_SK_E = "7550253e1147aae48839c1f8af80d2770fb7a4c763afe7d0afa7e0f42a5b3689"

P256_RFC_PK_R = "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40ba" \
                "d9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006"

P256_RFC_PK_E = "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824f" \
                "c1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291"

P256_RFC_ECDH = "a65d78f0f0b1a25e3f63a1447a8ec2ea0cb84b9b0d2e76332c8a92253ba4ace2"

P256_ORDER_BYTES = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551".hexbytes

# Straightforward reference: value in [1, n - 1] by lexicographic comparison
# of the big-endian bytes.
def p256_reference_in_range(b : Bytes) : Bool
  b.size == 32 && (b <=> P256_ORDER_BYTES) < 0 && b.any? { |x| x != 0 }
end

# *b* plus a small signed *delta*, as 32 big-endian bytes.
def p256_add_small(b : Bytes, delta : Int32) : Bytes
  out = b.dup
  i = 31
  carry = delta
  while carry != 0 && i >= 0
    v = out[i].to_i + carry
    out[i] = (v & 0xff).to_u8
    carry = v >> 8
    i -= 1
  end
  out
end

describe Age::P256 do
  describe ".public_from_private" do
    it "derives the base point from the scalar 1" do
      assert_equal "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        Age::P256.public_from_private("0000000000000000000000000000000000000000000000000000000000000001".hexbytes).hexstring
    end

    it "derives 2G" do
      assert_equal "037cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
        Age::P256.public_from_private("0000000000000000000000000000000000000000000000000000000000000002".hexbytes).hexstring
    end

    it "derives 3G" do
      assert_equal "025ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
        Age::P256.public_from_private("0000000000000000000000000000000000000000000000000000000000000003".hexbytes).hexstring
    end

    it "derives 4G" do
      assert_equal "02e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852",
        Age::P256.public_from_private("0000000000000000000000000000000000000000000000000000000000000004".hexbytes).hexstring
    end

    it "derives the RFC 9180 recipient key" do
      assert_equal "02a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40ba",
        Age::P256.public_from_private(P256_RFC_SK_R.hexbytes).hexstring
    end

    it "derives the RFC 9180 ephemeral key" do
      assert_equal "03c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824fc1",
        Age::P256.public_from_private(P256_RFC_SK_E.hexbytes).hexstring
    end

    it "negates the point for the order minus one" do
      # (n - 1) * G = -G, which keeps the x coordinate and flips the parity bit
      # of y from odd to even, so the compressed prefix becomes 0x02.
      n_minus_one = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550".hexbytes
      assert_equal "026b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        Age::P256.public_from_private(n_minus_one).hexstring
    end

    it "rejects an out of range private key" do
      order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551".hexbytes
      assert_raises(Age::Error) { Age::P256.public_from_private(order) }
      # Just above the order: the low limb is small, so a comparison that
      # looked at the low limb instead of the most significant difference
      # would wrongly accept it.
      above = "ffffffff00000000ffffffffffffffffbce6faada7179e850000000000000000".hexbytes
      assert_raises(Age::Error) { Age::P256.public_from_private(above) }
      assert_raises(Age::Error) { Age::P256.public_from_private(Bytes.new(32)) }
      assert_raises(Age::Error) { Age::P256.public_from_private(Bytes.new(31, 1_u8)) }
    end
  end

  describe ".shared_secret" do
    it "matches the RFC 9180 ephemeral to recipient ECDH output" do
      assert_equal P256_RFC_ECDH,
        Age::P256.shared_secret(P256_RFC_SK_R.hexbytes, P256_RFC_PK_E.hexbytes).hexstring
    end

    it "is symmetric" do
      assert_equal P256_RFC_ECDH,
        Age::P256.shared_secret(P256_RFC_SK_E.hexbytes, P256_RFC_PK_R.hexbytes).hexstring
    end

    it "accepts a compressed peer key" do
      compressed = Age::P256.compress(P256_RFC_PK_E.hexbytes)
      assert_equal 33, compressed.size
      assert_equal P256_RFC_ECDH, Age::P256.shared_secret(P256_RFC_SK_R.hexbytes, compressed).hexstring
    end

    it "rejects a peer key that is not on the curve" do
      off_curve = P256_RFC_PK_E.hexbytes
      off_curve[64] ^= 0x01_u8
      assert_raises(Age::Error) { Age::P256.shared_secret(P256_RFC_SK_R.hexbytes, off_curve) }
    end

    it "rejects a peer key with the wrong length" do
      assert_raises(Age::Error) { Age::P256.shared_secret(P256_RFC_SK_R.hexbytes, Bytes.new(64)) }
    end

    it "rejects a private key of zero" do
      assert_raises(Age::Error) { Age::P256.shared_secret(Bytes.new(32), P256_RFC_PK_E.hexbytes) }
    end
  end

  describe ".generate_keypair" do
    it "returns a 32-byte private key and a 33-byte compressed public key" do
      private_key, public_key = Age::P256.generate_keypair
      assert_equal 32, private_key.size
      assert_equal 33, public_key.size
      assert_equal public_key.hexstring, Age::P256.public_from_private(private_key).hexstring
    end

    it "agrees on the shared secret from both sides" do
      private_a, public_a = Age::P256.generate_keypair
      private_b, public_b = Age::P256.generate_keypair
      secret_a = Age::P256.shared_secret(private_a, public_b)
      secret_b = Age::P256.shared_secret(private_b, public_a)
      assert_equal 32, secret_a.size
      assert_equal secret_a.hexstring, secret_b.hexstring
    end
  end

  describe ".compress and .decompress" do
    it "round trips a compressed point" do
      compressed = Age::P256.public_from_private(P256_RFC_SK_R.hexbytes)
      uncompressed = Age::P256.decompress(compressed)
      assert_equal 65, uncompressed.size
      assert_equal 0x04_u8, uncompressed[0]
      assert_equal P256_RFC_PK_R, uncompressed.hexstring
      assert_equal compressed.hexstring, Age::P256.compress(uncompressed).hexstring
    end

    it "round trips the base point" do
      compressed = Age::P256.compress(
        ("04" + "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
         "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5").hexbytes)
      assert_equal "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", compressed.hexstring
    end

    it "rejects an unknown compression prefix" do
      bad = Age::P256.compress(P256_RFC_PK_R.hexbytes)
      bad[0] = 0x05_u8
      assert_raises(Age::Error) { Age::P256.decompress(bad) }
    end

    it "rejects a compressed x coordinate that is not reduced" do
      bad = Bytes.new(33)
      bad[0] = 0x02_u8
      # p itself, which is not a valid field element.
      "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff".hexbytes.copy_to(bad + 1)
      assert_raises(Age::Error) { Age::P256.decompress(bad) }

      # p + 2^128 - something small: larger than p with a tiny low limb, which
      # a comparison that started at the low limb would accept.
      above = Bytes.new(33)
      above[0] = 0x02_u8
      "ffffffff00000001000000000000000100000000000000000000000000000000".hexbytes.copy_to(above + 1)
      assert_raises(Age::Error) { Age::P256.decompress(above) }
    end

    it "rejects an uncompressed point that is not on the curve" do
      bad = P256_RFC_PK_R.hexbytes
      bad[0] = 0x04_u8
      bad[63] ^= 0x01_u8
      assert_raises(Age::Error) { Age::P256.decompress(bad) }
    end

    it "rejects an uncompressed point with the wrong prefix" do
      bad = P256_RFC_PK_R.hexbytes
      bad[0] = 0x03_u8
      assert_raises(Age::Error) { Age::P256.decompress(bad) }
    end

    it "rejects a public key of the wrong length" do
      assert_raises(Age::Error) { Age::P256.decompress(Bytes.new(34)) }
      assert_raises(Age::Error) { Age::P256.compress(Bytes.new(64)) }
    end
  end

  describe "scalar range check" do
    it "rejects 0, n, n + 1 and all 0xFF" do
      [Bytes.new(32), P256_ORDER_BYTES, p256_add_small(P256_ORDER_BYTES, 1), Bytes.new(32, 0xff_u8)].each do |bad|
        assert_equal false, Age::P256.scalar_in_range?(bad)
        assert_raises(Age::Error) { Age::P256.public_from_private(bad) }
        assert_raises(Age::Error) { Age::P256.uncompressed_from_private(bad) }
      end
    end

    it "accepts 1 and n - 1" do
      one = Bytes.new(32)
      one[31] = 1_u8
      [one, p256_add_small(P256_ORDER_BYTES, -1)].each do |good|
        assert_equal true, Age::P256.scalar_in_range?(good)
        assert_equal 33, Age::P256.public_from_private(good).size
      end
    end

    it "rejects a wrong size" do
      assert_equal false, Age::P256.scalar_in_range?(Bytes.new(31, 1_u8))
      assert_equal false, Age::P256.scalar_in_range?(Bytes.new(33, 1_u8))
    end

    it "agrees with a byte-wise reference on random values and limb boundaries" do
      random = Random.new(41_u64)
      1000.times do
        candidate = random.random_bytes(32)
        # Share a random-length prefix with n so the comparison is decided at
        # every byte position, not only the first.
        prefix = random.rand(0..32)
        P256_ORDER_BYTES[0, prefix].copy_to(candidate)
        candidate[prefix] = (P256_ORDER_BYTES[prefix].to_i + random.rand(-1..1)).clamp(0, 255).to_u8 if prefix < 32
        assert_equal p256_reference_in_range(candidate), Age::P256.scalar_in_range?(candidate)
      end
      1000.times do
        candidate = random.random_bytes(32)
        assert_equal p256_reference_in_range(candidate), Age::P256.scalar_in_range?(candidate)
      end
    end
  end
end
