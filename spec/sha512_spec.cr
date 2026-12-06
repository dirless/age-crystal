require "./support/minitest_helper"

# FIPS 180-4 vectors for SHA-512. The empty string, "abc", the 112-byte
# two-block message and one million "a" bytes are the published examples from
# FIPS 180-4 / the NIST CSRC examples; the padding boundary digests (111, 112,
# 113, 127, 128 bytes) were generated with Python hashlib:
# hashlib.sha512(b"a" * n).hexdigest().
describe Age::SHA512 do
  describe ".digest" do
    it "hashes the empty string" do
      assert_equal "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" \
                   "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        Age::SHA512.digest(Bytes.new(0)).hexstring
    end

    it "hashes abc" do
      assert_equal "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" \
                   "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        Age::SHA512.digest("abc".to_slice).hexstring
    end

    it "hashes the 896-bit FIPS two-block message" do
      message = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno" \
                "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
      assert_equal 112, message.bytesize
      assert_equal "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018" \
                   "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        Age::SHA512.digest(message.to_slice).hexstring
    end

    # Gated: a debug build spends seconds hashing one million bytes.
    it "hashes one million a bytes" do
      skip "set AGE_SLOW_TESTS=1" unless ENV["AGE_SLOW_TESTS"]?

      assert_equal "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb" \
                   "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        Age::SHA512.digest(Bytes.new(1_000_000, 0x61_u8)).hexstring
    end

    it "pads a 111-byte message without an extra block" do
      assert_equal "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef8681819692176" \
                   "0b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
        Age::SHA512.digest(Bytes.new(111, 0x61_u8)).hexstring
    end

    it "pads a 112-byte message into an extra block" do
      assert_equal "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32" \
                   "bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
        Age::SHA512.digest(Bytes.new(112, 0x61_u8)).hexstring
    end

    it "pads a 113-byte message into an extra block" do
      assert_equal "55ddd8ac210a6e18ba1ee055af84c966e0dbff091c43580ae1be703bdb85da31" \
                   "acf6948cf5bd90c55a20e5450f22fb89bd8d0085e39f85a86cc46abbca75e24d",
        Age::SHA512.digest(Bytes.new(113, 0x61_u8)).hexstring
    end

    it "pads a 128-byte message into an extra block" do
      assert_equal "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a24" \
                   "3667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
        Age::SHA512.digest(Bytes.new(128, 0x61_u8)).hexstring
    end

    it "writes into a caller supplied destination" do
      dst = Bytes.new(Age::SHA512::DIGEST_SIZE)
      Age::SHA512.digest("abc".to_slice, dst)
      assert_equal "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" \
                   "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        dst.hexstring
    end
  end

  describe "streaming" do
    it "matches the one-shot digest when fed one byte at a time" do
      data = Bytes.new(129, 0x61_u8)
      context = Age::SHA512::Context.new
      data.each { |byte| context.update(byte) }
      assert_equal Age::SHA512.digest(data).hexstring, context.final.hexstring
    end

    it "matches the one-shot digest when fed in 7-byte chunks" do
      data = Bytes.new(1_000_000, 0x61_u8)
      context = Age::SHA512::Context.new
      pos = 0
      while pos < data.size
        context.update(data[pos, Math.min(7, data.size - pos)])
        pos += 7
      end
      assert_equal Age::SHA512.digest(data).hexstring, context.final.hexstring
    end

    it "matches the one-shot digest across uneven chunk boundaries" do
      data = Bytes.new(1024) { |i| (i % 251).to_u8 }
      context = Age::SHA512::Context.new
      context.update(data[0, 1])
      context.update(data[1, 200])
      context.update(data[201, 127])
      context.update(data[328, 696])
      assert_equal Age::SHA512.digest(data).hexstring, context.final.hexstring
    end

    it "reuses a context after reset" do
      context = Age::SHA512::Context.new
      context.update(Bytes.new(300, 0x61_u8))
      context.final
      context.reset
      context.update(Bytes.new(112, 0x61_u8))
      assert_equal "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32" \
                   "bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
        context.final.hexstring
    end

    it "rejects a digest buffer that is too small" do
      assert_raises(IndexError) { Age::SHA512::Context.new.final(Bytes.new(Age::SHA512::DIGEST_SIZE - 1)) }
    end
  end
end
