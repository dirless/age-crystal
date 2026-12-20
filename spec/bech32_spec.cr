require "./support/minitest_helper"

describe Age::Bech32 do
  # Produced by the Go age/keygen CLI, so these are cross-implementation vectors.
  GO_PUBLIC = "age17accwk8nstqnhcqatugl50vepg4lkdynknghxtfv7ane07a4u9kqwky4vz"
  GO_SECRET = "AGE-SECRET-KEY-1D0ZZT8WPR72K4VCWHXZ6AM3AH89TWQGETWLQ8HQYF4JTYXETL5ZQU2T8AE"

  describe ".decode" do
    it "decodes a Go-generated public key and round-trips it" do
      hrp, data = Age::Bech32.decode(GO_PUBLIC)
      assert_equal "age", hrp
      assert_equal 32, data.size
      assert_equal GO_PUBLIC, Age::Bech32.encode(hrp, data)
    end

    it "decodes a Go-generated secret key and round-trips it" do
      hrp, data = Age::Bech32.decode(GO_SECRET)
      assert_equal "age-secret-key-", hrp
      assert_equal 32, data.size
      assert_equal GO_SECRET, Age::Bech32.encode(hrp, data).upcase
    end

    it "accepts a fully upper-case public key" do
      _, data = Age::Bech32.decode(GO_PUBLIC.upcase)
      assert_equal 32, data.size
      _, expected = Age::Bech32.decode(GO_PUBLIC)
      assert_equal expected.hexstring, data.hexstring
    end

    it "rejects a mixed-case key" do
      mixed = "Age1" + GO_PUBLIC[4..]
      assert_raises(Age::Error) { Age::Bech32.decode(mixed) }
    end

    it "rejects a bad checksum" do
      tampered = GO_PUBLIC[0, GO_PUBLIC.size - 1] + (GO_PUBLIC[-1] == 'q' ? "p" : "q")
      assert_raises(Age::Error) { Age::Bech32.decode(tampered) }
    end

    it "rejects a character outside the charset" do
      assert_raises(Age::Error) { Age::Bech32.decode("age1" + "b" * 58) }
    end

    it "rejects a non-printable character" do
      assert_raises_message(Age::Error, "Invalid bech32 character code") do
        Age::Bech32.decode("age1qqqqqq\u0001")
      end
    end

    it "rejects a missing separator" do
      assert_raises(Age::Error) { Age::Bech32.decode("ageqqqqqqq") }
    end

    it "rejects an empty HRP" do
      assert_raises(Age::Error) { Age::Bech32.decode("1" + GO_PUBLIC[4..]) }
    end

    it "rejects an empty string" do
      assert_raises(Age::Error) { Age::Bech32.decode("") }
    end

    it "rejects a string longer than 90 characters" do
      assert_raises(Age::Error) { Age::Bech32.decode(GO_PUBLIC + "q" * 40) }
    end

    it "accepts a long key when the BIP-173 length cap is disabled" do
      # The age spec drops the 90-character limit for key encodings; a
      # mlkem768x25519 recipient is far past it.
      data = Bytes.new(64, 7_u8)
      encoded = Age::Bech32.encode("age1pq", data)

      assert encoded.size > 90
      assert_raises(Age::Error) { Age::Bech32.decode(encoded) }
      hrp, decoded = Age::Bech32.decode(encoded, nil)
      assert_equal "age1pq", hrp
      assert_equal data.hexstring, decoded.hexstring
    end

    it "accepts a long key within an exact encoded length and rejects one byte more" do
      data = Bytes.new(1216, 7_u8)
      encoded = Age::Bech32.encode("age1pq", data)
      limit = Age::Bech32.encoded_length("age1pq", 1216)

      assert_equal 1959, limit
      assert_equal limit, encoded.bytesize
      assert_equal 2015, Age::Bech32.encoded_length("age1tagpq", 1249)
      assert_raises_message(Age::Error, "too long") do
        Age::Bech32.decode(encoded + "q", limit)
      end
      hrp, decoded = Age::Bech32.decode(encoded, limit)
      assert_equal "age1pq", hrp
      assert_equal data.hexstring, decoded.hexstring
    end

    it "rejects non padding bits" do
      # 5-bit payload of 5 groups (25 bits) cannot carry a whole number of bytes
      # without non-zero padding.
      assert_raises(Age::Error) { Age::Bech32.decode("age1qqqqqqqqqqv") }
    end
  end

  describe ".encode" do
    it "round-trips every generated keypair" do
      keypair = Age.keygen
      hrp, data = Age::Bech32.decode(keypair.public_key.value)
      assert_equal "age", hrp
      assert_equal keypair.public_key.value, Age::Bech32.encode("age", data)
    end

    it "round-trips an empty payload" do
      encoded = Age::Bech32.encode("age", Bytes.empty)
      hrp, data = Age::Bech32.decode(encoded)
      assert_equal "age", hrp
      assert_equal 0, data.size
    end

    it "computes the checksum over the lower-case HRP" do
      _, data = Age::Bech32.decode(GO_SECRET)
      # An upper-case HRP has to produce the same string the age CLI does,
      # which means a lower-case checksum and an all-upper result.
      assert_equal GO_SECRET, Age::Bech32.encode("AGE-SECRET-KEY-", data)
      assert_equal Age::Bech32.encode("age-secret-key-", data).upcase, Age::Bech32.encode("AGE-SECRET-KEY-", data)
    end

    it "decodes an upper-case string it encoded itself" do
      _, data = Age::Bech32.decode(GO_SECRET)
      encoded = Age::Bech32.encode("AGE-PLUGIN-EXAMPLE-", data)
      assert_equal encoded, encoded.upcase
      hrp, decoded = Age::Bech32.decode(encoded)
      assert_equal "age-plugin-example-", hrp
      assert_equal data.hexstring, decoded.hexstring
    end

    it "keeps an upper-case HRP and payload in one case" do
      {1, 2, 31, 32, 33, 1216}.each do |size|
        data = Random::Secure.random_bytes(size)
        upper = Age::Bech32.encode("AGE-PLUGIN-EXAMPLE-", data)

        assert_equal Age::Bech32.encode("age-plugin-example-", data).upcase, upper
        assert_equal upper, upper.upcase
        hrp, decoded = Age::Bech32.decode(upper, nil)
        assert_equal "age-plugin-example-", hrp
        assert_equal data.hexstring, decoded.hexstring
      end
    end

    it "rejects a mixed-case HRP" do
      assert_raises(Age::Error) { Age::Bech32.encode("Age", Bytes.new(32)) }
    end

    it "rejects an empty HRP when encoding" do
      assert_raises(Age::Error) { Age::Bech32.encode("", Bytes.new(32)) }
      assert_raises(Age::Error) { Age::Bech32.encode("", Bytes.empty) }
    end

    it "keeps the caller's data intact through the wiped intermediates" do
      data = Random::Secure.random_bytes(32)
      original = data.dup

      hrp, decoded = Age::Bech32.decode(Age::Bech32.encode("age", data))

      assert_equal original.hexstring, data.hexstring
      assert_equal "age", hrp
      assert_equal original.hexstring, decoded.hexstring
    end
  end
end
