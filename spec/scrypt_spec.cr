require "./support/minitest_helper"
require "../src/age/scrypt"

describe Age::Scrypt do
  describe ".hash" do
    it "matches RFC 7914 vector 1 (empty password and salt)" do
      digest = Age::Scrypt.hash(Bytes.empty, Bytes.empty, 16, 1, 1, 64)

      assert_equal "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
        digest.hexstring
    end

    it "matches RFC 7914 vector 2 (password 'password', salt 'NaCl', p = 16)" do
      digest = Age::Scrypt.hash("password".to_slice, "NaCl".to_slice, 1024, 8, 16, 64)

      assert_equal "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
        digest.hexstring
    end

    it "matches RFC 7914 vector 3 (password 'pleaseletmein', N = 16384)" do
      digest = Age::Scrypt.hash("pleaseletmein".to_slice, "SodiumChloride".to_slice, 16384, 8, 1, 64)

      assert_equal "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
        digest.hexstring
    end

    it "returns an empty key when dk_len is zero" do
      assert_equal 0, Age::Scrypt.hash(Bytes.empty, Bytes.empty, 2, 1, 1, 0).size
    end

    it "raises for an N that is not a power of two" do
      assert_raises(Age::Error) do
        Age::Scrypt.hash(Bytes.empty, Bytes.empty, 15, 1, 1, 64)
      end
    end

    it "raises for out-of-range parameters" do
      assert_raises(Age::Error) { Age::Scrypt.hash(Bytes.empty, Bytes.empty, 1, 1, 1, 64) }
      assert_raises(Age::Error) { Age::Scrypt.hash(Bytes.empty, Bytes.empty, 16, 0, 1, 64) }
      assert_raises(Age::Error) { Age::Scrypt.hash(Bytes.empty, Bytes.empty, 16, 1, 0, 64) }
      assert_raises(Age::Error) { Age::Scrypt.hash(Bytes.empty, Bytes.empty, 16, 1, 1, -1) }
      # r and p so large that one block or the PBKDF2 output cannot be sliced.
      assert_raises(Age::Error) { Age::Scrypt.hash(Bytes.empty, Bytes.empty, 16, 1 << 24, 1, 64) }
      assert_raises(Age::Error) { Age::Scrypt.hash(Bytes.empty, Bytes.empty, 16, 1 << 20, 1 << 20, 64) }
    end
  end

  describe ".derive_passphrase_key" do
    it "derives 32 bytes of scrypt over the info string followed by the salt" do
      passphrase = "a passphrase".to_slice
      salt = Bytes.new(16, 7_u8)

      info = "age-encryption.org/v1/scrypt".to_slice
      full_salt = Bytes.new(info.size + salt.size)
      info.copy_to(full_salt)
      salt.copy_to(full_salt + info.size)
      expected = Age::Scrypt.hash(passphrase, full_salt, 1 << 10, 8, 1, 32)

      assert_equal expected.hexstring, Age::Scrypt.derive_passphrase_key(passphrase, salt, 10).hexstring
    end

    it "is deterministic for the same passphrase, salt and work factor" do
      salt = Bytes.new(16, 1_u8)
      first = Age::Scrypt.derive_passphrase_key("passphrase".to_slice, salt, 8)
      second = Age::Scrypt.derive_passphrase_key("passphrase".to_slice, salt, 8)

      assert_equal 32, first.size
      assert_equal first.hexstring, second.hexstring
    end

    it "changes with the salt and with the work factor" do
      salt = Bytes.new(16, 1_u8)
      base = Age::Scrypt.derive_passphrase_key("passphrase".to_slice, salt, 8).hexstring

      refute_equal base, Age::Scrypt.derive_passphrase_key("passphrase".to_slice, Bytes.new(16, 2_u8), 8).hexstring
      refute_equal base, Age::Scrypt.derive_passphrase_key("passphrase".to_slice, salt, 9).hexstring
      refute_equal base, Age::Scrypt.derive_passphrase_key("other".to_slice, salt, 8).hexstring
    end

    it "defaults to the age work factor" do
      assert_equal 18, Age::Scrypt::DEFAULT_LOG_N
    end

    it "raises for a work factor outside 1..30" do
      salt = Bytes.new(16, 1_u8)

      assert_raises(Age::Error) { Age::Scrypt.derive_passphrase_key("passphrase".to_slice, salt, 0) }
      assert_raises(Age::Error) { Age::Scrypt.derive_passphrase_key("passphrase".to_slice, salt, 31) }
    end
  end
end
