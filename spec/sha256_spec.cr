require "./support/minitest_helper"

# FIPS 180-4 vectors for SHA-256, RFC 4231 for HMAC-SHA256, RFC 5869 for
# HKDF-SHA-256. The padding boundary digests (55, 56, 57, 63, 64, 65 bytes) were
# generated with Python hashlib: hashlib.sha256(b"a" * n).hexdigest().
describe Age::SHA256 do
  describe ".digest" do
    it "hashes the empty string" do
      assert_equal "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        Age::SHA256.digest(Bytes.new(0)).hexstring
    end

    it "hashes abc" do
      assert_equal "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        Age::SHA256.digest("abc".to_slice).hexstring
    end

    it "hashes the 56-byte FIPS two-block message" do
      message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
      assert_equal "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        Age::SHA256.digest(message.to_slice).hexstring
    end

    it "hashes one million a bytes" do
      assert_equal "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        Age::SHA256.digest(Bytes.new(1_000_000, 0x61_u8)).hexstring
    end

    it "pads a 55-byte message without an extra block" do
      assert_equal "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        Age::SHA256.digest(Bytes.new(55, 0x61_u8)).hexstring
    end

    it "pads a 56-byte message into an extra block" do
      assert_equal "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        Age::SHA256.digest(Bytes.new(56, 0x61_u8)).hexstring
    end

    it "pads a 57-byte message into an extra block" do
      assert_equal "f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6",
        Age::SHA256.digest(Bytes.new(57, 0x61_u8)).hexstring
    end

    it "pads a 63-byte message into an extra block" do
      assert_equal "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        Age::SHA256.digest(Bytes.new(63, 0x61_u8)).hexstring
    end

    it "pads a 64-byte message into an extra block" do
      assert_equal "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        Age::SHA256.digest(Bytes.new(64, 0x61_u8)).hexstring
    end

    it "pads a 65-byte message into an extra block" do
      assert_equal "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
        Age::SHA256.digest(Bytes.new(65, 0x61_u8)).hexstring
    end

    it "writes into a caller supplied destination" do
      dst = Bytes.new(Age::SHA256::DIGEST_SIZE)
      Age::SHA256.digest("abc".to_slice, dst)
      assert_equal "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        dst.hexstring
    end
  end

  describe "streaming" do
    it "matches the one-shot digest when fed one byte at a time" do
      data = Bytes.new(65, 0x61_u8)
      context = Age::SHA256::Context.new
      data.each { |byte| context.update(byte) }
      assert_equal Age::SHA256.digest(data).hexstring, context.final.hexstring
    end

    it "matches the one-shot digest when fed in 7-byte chunks" do
      data = Bytes.new(1_000_000, 0x61_u8)
      context = Age::SHA256::Context.new
      pos = 0
      while pos < data.size
        context.update(data[pos, Math.min(7, data.size - pos)])
        pos += 7
      end
      assert_equal Age::SHA256.digest(data).hexstring, context.final.hexstring
    end

    it "matches the one-shot digest across uneven chunk boundaries" do
      data = Bytes.new(1024) { |i| (i % 251).to_u8 }
      context = Age::SHA256::Context.new
      context.update(data[0, 1])
      context.update(data[1, 200])
      context.update(data[201, 127])
      context.update(data[328, 696])
      assert_equal Age::SHA256.digest(data).hexstring, context.final.hexstring
    end

    it "reuses a context after reset" do
      context = Age::SHA256::Context.new
      context.update(Bytes.new(100, 0x61_u8))
      context.final
      context.reset
      context.update(Bytes.new(56, 0x61_u8))
      assert_equal "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        context.final.hexstring
    end

    it "rejects a digest buffer that is too small" do
      assert_raises(IndexError) { Age::SHA256::Context.new.final(Bytes.new(Age::SHA256::DIGEST_SIZE - 1)) }
    end

    it "resumes from a saved chaining state" do
      prefix = Bytes.new(64, 0x61_u8)
      suffix = Bytes.new(100, 0x62_u8)
      context = Age::SHA256::Context.new
      context.update(prefix)
      saved = context.state
      context.update(suffix)
      expected = context.final.hexstring

      resumed = Age::SHA256::Context.new
      resumed.load_state(saved, 64_u64)
      resumed.update(suffix)
      assert_equal expected, resumed.final.hexstring
    end
  end
end

describe Age::HMAC do
  describe ".digest" do
    it "matches RFC 4231 test case 1" do
      assert_equal "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        Age::HMAC.digest(Bytes.new(20, 0x0b_u8), "Hi There".to_slice).hexstring
    end

    it "matches RFC 4231 test case 2" do
      assert_equal "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        Age::HMAC.digest("Jefe".to_slice, "what do ya want for nothing?".to_slice).hexstring
    end

    it "matches RFC 4231 test case 3" do
      assert_equal "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        Age::HMAC.digest(Bytes.new(20, 0xaa_u8), Bytes.new(50, 0xdd_u8)).hexstring
    end

    it "matches RFC 4231 test case 4" do
      key = Bytes.new(25) { |i| (i + 1).to_u8 }
      assert_equal "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        Age::HMAC.digest(key, Bytes.new(50, 0xcd_u8)).hexstring
    end

    it "matches RFC 4231 test case 5 (output truncated to 128 bits)" do
      mac = Age::HMAC.digest(Bytes.new(20, 0x0c_u8), "Test With Truncation".to_slice)
      assert_equal "a3b6167473100ee06e0c796c2955552b", mac[0, 16].hexstring
    end

    it "matches RFC 4231 test case 6" do
      assert_equal "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        Age::HMAC.digest(Bytes.new(131, 0xaa_u8), "Test Using Larger Than Block-Size Key - Hash Key First".to_slice).hexstring
    end

    it "matches RFC 4231 test case 7" do
      data = "This is a test using a larger than block-size key and a larger " \
             "than block-size data. The key needs to be hashed before being " \
             "used by the HMAC algorithm."
      assert_equal "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        Age::HMAC.digest(Bytes.new(131, 0xaa_u8), data.to_slice).hexstring
    end

    it "matches the one-shot digest when the message is fed in chunks" do
      data = Bytes.new(4096) { |i| (i % 251).to_u8 }
      context = Age::HMAC::Context.new(Bytes.new(32, 0x0b_u8))
      pos = 0
      while pos < data.size
        context.update(data[pos, Math.min(13, data.size - pos)])
        pos += 13
      end
      assert_equal Age::HMAC.digest(Bytes.new(32, 0x0b_u8), data).hexstring,
        context.final.hexstring
    end

    it "wipes the key-derived state and is idempotent" do
      key = Bytes.new(48) { |i| (i * 3 + 1).to_u8! }
      data = "message".to_slice
      expected = Age::HMAC.digest(key, data).hexstring

      context = Age::HMAC::Context.new(key)
      context.update(data)
      context.wipe
      context.wipe
      # Nothing of the key survives: a restarted MAC is no longer the real one.
      context.reset
      context.update(data)
      refute_equal expected, context.final.hexstring

      # The one-shot helper wipes its own context without disturbing the result.
      assert_equal expected, Age::HMAC.digest(key, data).hexstring
      # The caller's key is never touched.
      assert_equal Bytes.new(48) { |i| (i * 3 + 1).to_u8! }, key
    end

    it "wipes a SHA-256 context back to zero" do
      context = Age::SHA256::Context.new
      context.update(Bytes.new(100, 0xab_u8))
      context.wipe
      context.wipe
      assert_equal StaticArray(UInt32, 8).new(0_u32), context.state
      context.reset
      context.update("abc".to_slice)
      assert_equal Age::SHA256.digest("abc".to_slice).hexstring, context.final.hexstring
    end

    it "restarts on the same key after final" do
      key = Bytes.new(48) { |i| (i * 3 + 1).to_u8! }
      data = Bytes.new(300) { |i| (i * 7 % 256).to_u8! }
      context = Age::HMAC::Context.new(key)
      context.update(data)
      first = context.final.hexstring
      assert_equal Age::HMAC.digest(key, data).hexstring, first

      context.reset
      context.update(data[0, 100])
      context.update(data[100, 200])
      assert_equal first, context.final.hexstring
    end
  end
end

describe Age::HKDF do
  describe ".sha256" do
    it "matches RFC 5869 test case 1" do
      ikm = Bytes.new(22, 0x0b_u8)
      salt = "000102030405060708090a0b0c".hexbytes
      info = "f0f1f2f3f4f5f6f7f8f9".hexbytes
      assert_equal "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf" \
                   "34007208d5b887185865",
        Age::HKDF.sha256(ikm, salt, info, 42).hexstring
    end

    it "matches RFC 5869 test case 3 with empty salt and empty info" do
      ikm = Bytes.new(22, 0x0b_u8)
      assert_equal "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d" \
                   "9d201395faa4b61a96c8",
        Age::HKDF.sha256(ikm, Bytes.new(0), Bytes.new(0), 42).hexstring
    end

    it "returns an empty slice for a requested length of 0" do
      output = Age::HKDF.sha256(Bytes.new(22, 0x0b_u8), Bytes.new(0), Bytes.new(0), 0)
      assert_equal 0, output.size
    end

    it "fills exactly two expand blocks for a 64-byte request" do
      ikm = Bytes.new(22, 0x0b_u8)
      salt = "000102030405060708090a0b0c".hexbytes
      info = "f0f1f2f3f4f5f6f7f8f9".hexbytes
      # Same as test case 1 with L = 64, so the first 42 bytes must agree.
      assert_equal "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf" \
                   "34007208d5b887185865b4b0a85a993b89b9b65683d60f0106d28fff039d0b6f",
        Age::HKDF.sha256(ikm, salt, info, 64).hexstring
    end

    it "truncates the final block when the length is not a multiple of 32" do
      output = Age::HKDF.sha256(Bytes.new(22, 0x0b_u8), Bytes.new(0), Bytes.new(0), 33)
      assert_equal 33, output.size
      assert_equal "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d" \
                   "9d",
        output.hexstring
    end

    it "rejects a negative length and a length past 255 blocks" do
      assert_raises_message(ArgumentError, "must not be negative") do
        Age::HKDF.sha256(Bytes.new(0), Bytes.new(0), Bytes.new(0), -1)
      end

      assert_raises_message(ArgumentError, "exceeds 255 * HashLen") do
        Age::HKDF.sha256(Bytes.new(0), Bytes.new(0), Bytes.new(0), 255 * Age::SHA256::DIGEST_SIZE + 1)
      end
    end

    it "expands with an info string longer than HashLen" do
      ikm = Bytes.new(22, 0x0b_u8)
      salt = "000102030405060708090a0b0c".hexbytes
      info = Bytes.new(64) { |i| (0xc0 + i).to_u8! }
      # Cross-checked against a Python HKDF-SHA-256 implementation: an info
      # this long falls back from the stack buffer to a heap one.
      assert_equal "3bb7faabca176cd4ef55ebc8be13e27bd80636fb3d35fa5ddf6a4ccf59af83c8" \
                   "33f20460453d9ea41f43a8595f22fcdcdce6356ef1f30c6b15b97e64ba0d01dd" \
                   "297185ec3a8f0e709b9300dcde0a9093675e",
        Age::HKDF.sha256(ikm, salt, info, 82).hexstring
    end
  end
end
