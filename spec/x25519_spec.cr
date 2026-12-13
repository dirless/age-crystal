require "./support/minitest_helper"

# Test vectors for X25519 come from RFC 7748 (sections 5.2 and 6.1).
private def hex(s : String) : Bytes
  s.hexbytes
end

describe Age::X25519 do
  describe ".scalarmult" do
    it "matches RFC 7748 section 5.2 vector 1" do
      result = Age::X25519.scalarmult(
        hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
      assert_equal "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", result.hexstring
    end

    it "matches RFC 7748 section 5.2 vector 2" do
      result = Age::X25519.scalarmult(
        hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
        hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"))
      assert_equal "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", result.hexstring
    end

    it "matches RFC 7748 section 5.2 after 1 and 1000 iterations" do
      k = hex("0900000000000000000000000000000000000000000000000000000000000000")
      u = k.dup

      1000.times do |i|
        next_k = Age::X25519.scalarmult(k, u)
        u = k
        k = next_k

        if i == 0
          assert_equal "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", k.hexstring
        elsif i == 999
          assert_equal "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", k.hexstring
        end
      end
    end

    # Gated: a debug build needs minutes for a million scalar multiplications.
    it "matches RFC 7748 section 5.2 after 1,000,000 iterations" do
      skip "set AGE_SLOW_TESTS=1" unless ENV["AGE_SLOW_TESTS"]?

      k = hex("0900000000000000000000000000000000000000000000000000000000000000")
      u = k.dup

      1_000_000.times do
        next_k = Age::X25519.scalarmult(k, u)
        u = k
        k = next_k
      end

      assert_equal "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424", k.hexstring
    end
  end

  describe ".public_from_private" do
    it "derives the RFC 7748 section 6.1 Alice public key" do
      public_key = Age::X25519.public_from_private(
        hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
      assert_equal "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", public_key.hexstring
    end

    it "derives the RFC 7748 section 6.1 Bob public key" do
      public_key = Age::X25519.public_from_private(
        hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
      assert_equal "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", public_key.hexstring
    end
  end

  describe ".montgomery_from_ed25519" do
    it "maps the Ed25519 base point to the X25519 base point" do
      converted = Age::X25519.montgomery_from_ed25519(
        hex("58" + ("66" * 31)))
      assert_equal "0900000000000000000000000000000000000000000000000000000000000000", converted.hexstring
    end

    it "ignores the sign bit of x in the top byte" do
      unsigned = Age::X25519.montgomery_from_ed25519(hex("58" + ("66" * 30) + "66"))
      signed = Age::X25519.montgomery_from_ed25519(hex("58" + ("66" * 30) + "e6"))
      assert_equal unsigned.hexstring, signed.hexstring
    end

    it "rejects a y that is not canonical" do
      # p = 2^255 - 19 and 2^255 - 1 both reduce instead of round tripping.
      assert_raises(Age::Error) do
        Age::X25519.montgomery_from_ed25519(hex("ed" + ("ff" * 30) + "7f"))
      end
      assert_raises(Age::Error) do
        Age::X25519.montgomery_from_ed25519(hex("ff" + ("ff" * 31)))
      end
    end

    it "rejects a y with no matching x on the curve" do
      # y = 2, 7, 8 and 11 make u/v a non-square (checked against Python).
      [2, 7, 8, 11].each do |n|
        bytes = Bytes.new(32)
        bytes[0] = n.to_u8
        assert_raises(Age::Error) { Age::X25519.montgomery_from_ed25519(bytes) }
      end
    end

    it "accepts y values that are on the curve" do
      [3, 4, 5, 6, 9, 10].each do |n|
        bytes = Bytes.new(32)
        bytes[0] = n.to_u8
        assert_equal 32, Age::X25519.montgomery_from_ed25519(bytes).size
      end
    end

    it "rejects the degenerate y = 1 point" do
      assert_raises(Age::Error) do
        Age::X25519.montgomery_from_ed25519(hex("01" + ("00" * 30) + "00"))
      end
    end

    it "rejects an input that is not 32 bytes" do
      assert_raises(Age::Error) { Age::X25519.montgomery_from_ed25519(Bytes.new(31)) }
      assert_raises(Age::Error) { Age::X25519.montgomery_from_ed25519(Bytes.new(33)) }
    end
  end

  describe ".shared_secret" do
    it "computes the RFC 7748 section 6.1 shared secret in both directions" do
      alice_private = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
      alice_public = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
      bob_private = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
      bob_public = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
      expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

      assert_equal expected, Age::X25519.shared_secret(alice_private, bob_public).hexstring
      assert_equal expected, Age::X25519.shared_secret(bob_private, alice_public).hexstring
    end

    it "rejects the all-zero low-order point" do
      private_key = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")

      assert_raises(Age::Error) do
        Age::X25519.shared_secret(private_key, hex("00" * 32))
      end
    end

    it "rejects the u = 1 low-order point" do
      private_key = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")

      assert_raises(Age::Error) do
        Age::X25519.shared_secret(private_key, hex("01" + "00" * 31))
      end
    end

    it "rejects the order-8 low-order point" do
      private_key = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")

      assert_raises(Age::Error) do
        Age::X25519.shared_secret(
          private_key, hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"))
      end
    end

    it "rejects the further low-order point" do
      private_key = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")

      assert_raises(Age::Error) do
        Age::X25519.shared_secret(
          private_key, hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"))
      end
    end
  end

  describe ".generate_keypair" do
    it "returns two 32-byte keys whose public half matches the private key" do
      private_key, public_key = Age::X25519.generate_keypair

      assert_equal 32, private_key.size
      assert_equal 32, public_key.size
      assert_equal Age::X25519.public_from_private(private_key), public_key
    end

    it "generates distinct keypairs" do
      private_keys = Array.new(3) { Age::X25519.generate_keypair[0].hexstring }
      assert_equal 3, private_keys.uniq!.size
    end
  end

  describe "input sizes" do
    it "rejects scalars and points that are not 32 bytes" do
      ok = Bytes.new(32, 1_u8)
      [31, 33, 0, 64].each do |n|
        bad = Bytes.new(n, 1_u8)
        assert_raises(Age::Error) { Age::X25519.scalarmult(bad, ok) }
        assert_raises(Age::Error) { Age::X25519.scalarmult(ok, bad) }
        assert_raises(Age::Error) { Age::X25519.shared_secret(bad, ok) }
        assert_raises(Age::Error) { Age::X25519.shared_secret(ok, bad) }
        assert_raises(Age::Error) { Age::X25519.public_from_private(bad) }
      end
    end
  end
end
