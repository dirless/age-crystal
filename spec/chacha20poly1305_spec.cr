require "./support/minitest_helper"

# RFC 8439 appendix A.5 plaintext, encrypted with the appendix A.5 key and nonce but
# no AAD (this AEAD is empty-AAD only). Ciphertext is byte-identical to the RFC; the
# tag was produced with Python's cryptography ChaCha20Poly1305 and no AAD.
SUNSCREEN_KEY        = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f".hexbytes
SUNSCREEN_NONCE      = "070000004041424344454647".hexbytes
SUNSCREEN_PLAINTEXT  = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
SUNSCREEN_CIPHERTEXT = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" \
                       "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" \
                       "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3f" \
                       "f4def08e4b7a9de576d26586cec64b6116"
SUNSCREEN_TAG   = "6a23a4681fd59456aea1d29f82477216"
ZERO_AEAD_KEY   = Bytes.new(32)
ZERO_AEAD_NONCE = Bytes.new(12)
POLY_KEY        = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b".hexbytes
POLY_MESSAGE    = "Cryptographic Forum Research Group"
POLY_TAG        = "a8061dc1305136c6c22b8baf0c0127a9"
AEAD_TAG_SIZE   = Age::ChaCha20Poly1305::TAG_SIZE

describe Age::ChaCha20Poly1305 do
  describe ".encrypt" do
    it "matches the appendix A.5 vector with an empty-AAD tag" do
      sealed = Age::ChaCha20Poly1305.encrypt(SUNSCREEN_KEY, SUNSCREEN_NONCE, SUNSCREEN_PLAINTEXT.to_slice)

      assert_equal SUNSCREEN_PLAINTEXT.bytesize + AEAD_TAG_SIZE, sealed.size
      assert_equal SUNSCREEN_CIPHERTEXT, sealed[0, sealed.size - AEAD_TAG_SIZE].hexstring
      assert_equal SUNSCREEN_TAG, sealed[sealed.size - AEAD_TAG_SIZE, AEAD_TAG_SIZE].hexstring
    end

    it "produces only a tag for empty plaintext" do
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, Bytes.empty)

      assert_equal AEAD_TAG_SIZE, sealed.size
      assert_equal "4eb972c9a8fb3a1b382bb4d36f5ffad1", sealed.hexstring
    end

    it "seals a one byte plaintext" do
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "A".to_slice)

      assert_equal "de30e303ad6e0fdb71a731628adbc9a804", sealed.hexstring
    end
  end

  describe ".decrypt" do
    it "opens the appendix A.5 vector" do
      sealed = SUNSCREEN_CIPHERTEXT.hexbytes + SUNSCREEN_TAG.hexbytes
      plaintext = Age::ChaCha20Poly1305.decrypt(SUNSCREEN_KEY, SUNSCREEN_NONCE, sealed)

      assert_equal SUNSCREEN_PLAINTEXT, String.new(plaintext)
    end

    it "round-trips every block boundary" do
      [0, 1, 15, 16, 17, 63, 64, 65, 1000].each do |size|
        plaintext = Random::Secure.random_bytes(size)
        sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, plaintext)
        assert_equal size + AEAD_TAG_SIZE, sealed.size
        assert_equal plaintext.hexstring, Age::ChaCha20Poly1305.decrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, sealed).hexstring
      end
    end

    it "rejects a tampered tag" do
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "authenticate me".to_slice)
      sealed[sealed.size - 1] = sealed[sealed.size - 1] ^ 0x01_u8

      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.decrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, sealed)
      end
    end

    it "rejects tampered ciphertext" do
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "authenticate me".to_slice)
      sealed[0] = sealed[0] ^ 0x01_u8

      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.decrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, sealed)
      end
    end

    it "rejects a sealed input shorter than the tag" do
      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.decrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, Bytes.new(AEAD_TAG_SIZE - 1))
      end
    end

    it "rejects a wrong key" do
      wrong_key = Bytes.new(32, 0x42_u8)
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "wrong key".to_slice)

      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.decrypt(wrong_key, ZERO_AEAD_NONCE, sealed)
      end
    end
  end

  describe "parameter checks" do
    it "rejects a key that is not 32 bytes" do
      assert_raises_message(Age::Error, "key must be 32 bytes") do
        Age::ChaCha20Poly1305.encrypt(Bytes.new(31), ZERO_AEAD_NONCE, Bytes.empty)
      end
    end

    it "rejects a nonce that is not 12 bytes" do
      assert_raises_message(Age::Error, "nonce must be 12 bytes") do
        Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, Bytes.new(11), Bytes.empty)
      end
    end

    it "rejects a Poly1305 key that is not 32 bytes" do
      assert_raises_message(Age::Error, "Poly1305 key must be 32 bytes") do
        Age::Poly1305::State.new(Bytes.new(31))
      end
    end

    it "wipe clears the key, accumulator and buffered block" do
      real = Age::Poly1305.mac(POLY_KEY, POLY_MESSAGE.to_slice)
      state = Age::Poly1305::State.new(POLY_KEY)
      state.update(POLY_MESSAGE.to_slice)
      state.wipe
      tag = Bytes.new(16, 0xff_u8)
      state.final(tag)

      refute_equal real, tag
      assert_equal Bytes.new(16), tag
      state.wipe # idempotent
    end

    it "rejects a Poly1305 output buffer that cannot hold the tag" do
      state = Age::Poly1305::State.new(POLY_KEY)
      state.update(POLY_MESSAGE.to_slice)

      assert_raises(Age::Error) { state.final(Bytes.new(15)) }
    end
  end

  describe "output buffer overloads" do
    it "writes the same ciphertext as the allocating overload" do
      [0, 1, 16, 17, 64, 1000].each do |size|
        plaintext = Random::Secure.random_bytes(size)
        expected = Age::ChaCha20Poly1305.encrypt(SUNSCREEN_KEY, SUNSCREEN_NONCE, plaintext)
        dst = Bytes.new(size + AEAD_TAG_SIZE, 0xaa_u8)

        Age::ChaCha20Poly1305.encrypt(SUNSCREEN_KEY, SUNSCREEN_NONCE, plaintext, dst)

        assert_equal expected.hexstring, dst.hexstring
      end
    end

    it "writes the same plaintext as the allocating overload" do
      [0, 1, 16, 17, 64, 1000].each do |size|
        plaintext = Random::Secure.random_bytes(size)
        sealed = Age::ChaCha20Poly1305.encrypt(SUNSCREEN_KEY, SUNSCREEN_NONCE, plaintext)
        dst = Bytes.new(size)

        Age::ChaCha20Poly1305.decrypt(SUNSCREEN_KEY, SUNSCREEN_NONCE, sealed, dst)

        assert_equal plaintext.hexstring, dst.hexstring
      end
    end

    it "leaves the output untouched when the tag does not verify" do
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "no plaintext please".to_slice)
      sealed[sealed.size - 1] = sealed[sealed.size - 1] ^ 0x01_u8
      dst = Bytes.new(sealed.size - AEAD_TAG_SIZE, 0x5a_u8)

      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.decrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, sealed, dst)
      end
      assert_equal Bytes.new(sealed.size - AEAD_TAG_SIZE, 0x5a_u8).hexstring, dst.hexstring
    end

    it "raises when the encryption output is too small" do
      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "eight bytes".to_slice, Bytes.new(23))
      end
    end

    it "raises when the decryption output is too small" do
      sealed = Age::ChaCha20Poly1305.encrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, "eight bytes".to_slice)

      assert_raises(Age::Error) do
        Age::ChaCha20Poly1305.decrypt(ZERO_AEAD_KEY, ZERO_AEAD_NONCE, sealed, Bytes.new(7))
      end
    end
  end
end

describe Age::Poly1305 do
  describe ".mac" do
    it "matches the section 2.5.2 vector" do
      assert_equal POLY_TAG, Age::Poly1305.mac(POLY_KEY, POLY_MESSAGE.to_slice).hexstring
    end

    it "reduces an accumulator that reaches p" do
      # r = 1 after clamping, so two all-ones blocks leave h = 2^130 - 2, which is
      # p + 3 and therefore only correct if the final conditional subtraction of p
      # happens. Without it the tag would be 2^128 - 2.
      key = Bytes.new(32)
      key[0] = 1_u8
      expected = Bytes.new(16)
      expected[0] = 3_u8
      assert_equal expected.hexstring, Age::Poly1305.mac(key, Bytes.new(32, 0xFF_u8)).hexstring
    end

    it "returns s for an empty message" do
      assert_equal "101112131415161718191a1b1c1d1e1f",
        Age::Poly1305.mac("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexbytes, Bytes.empty).hexstring
    end

    it "returns zero for an empty message under a zero key" do
      assert_equal "00000000000000000000000000000000", Age::Poly1305.mac(Bytes.new(32), Bytes.empty).hexstring
    end

    it "agrees with the streaming state for any update split" do
      message = Random::Secure.random_bytes(1000)
      expected = Age::Poly1305.mac(POLY_KEY, message)

      {1, 7, 15, 16, 17, 63}.each do |step|
        state = Age::Poly1305::State.new(POLY_KEY)
        offset = 0
        while offset < message.size
          n = {step, message.size - offset}.min
          state.update(message[offset, n])
          offset += n
        end
        tag = Bytes.new(16)
        state.final(tag)

        assert_equal expected.hexstring, tag.hexstring
      end
    end
  end
end
