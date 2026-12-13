require "./support/minitest_helper"
require "../src/age/hpke"

# RFC 9180 Appendix A.5 test vectors for DHKEM(P-256, HKDF-SHA256),
# HKDF-SHA256, ChaCha20Poly1305 (kem_id 0x0010, kdf_id 0x0001, aead_id 0x0003),
# base mode. Every value below is copied from the RFC: the key derivation
# input, the resulting key pairs, the KEM outputs, the key schedule outputs and
# the three exported values.
#
# The AEAD step uses an empty AAD, which is what every age stanza passes:
# Age::ChaCha20Poly1305 implements the RFC 8439 framing for empty associated
# data, so HPKE refuses a non-empty aad instead of computing a different tag.
# The RFC's own encryption vectors for this ciphersuite use aad = "Count-0", so
# they are not reproduced here; spec/chacha20poly1305_spec.cr pins the AEAD
# against RFC 8439 and the age CLI interop specs cover it end to end.

HPKE_RFC_IKM_E = "f1f1a3bc95416871539ecb51c3a8f0cf608afb40fbbe305c0a72819d35c33f1f"

HPKE_RFC_IKM_R = "61092f3f56994dd424405899154a9918353e3e008171517ad576b900ddb275e7"

HPKE_RFC_SK_E = "7550253e1147aae48839c1f8af80d2770fb7a4c763afe7d0afa7e0f42a5b3689"

HPKE_RFC_SK_R = "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b"

HPKE_RFC_PK_E = "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824f" \
                "c1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291"

HPKE_RFC_PK_R = "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40ba" \
                "d9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006"

HPKE_RFC_INFO = "4f6465206f6e2061204772656369616e2055726e"

HPKE_RFC_ENC = HPKE_RFC_PK_E

HPKE_RFC_SHARED_SECRET = "806520f82ef0b03c823b7fc524b6b55a088f566b9751b89551c170f4113bd850"

HPKE_RFC_KEY = "a8f45490a92a3b04d1dbf6cf2c3939ad8bfc9bfcb97c04bffe116730c9dfe3fc"

HPKE_RFC_BASE_NONCE = "726b4390ed2209809f58c693"

HPKE_RFC_EXPORTER_SECRET = "4f9bd9b3a8db7d7c3a5b9d44fdc1f6e37d5d77689ade5ec44a7242016e6aa205"

describe Age::HPKE do
  describe "DHKEM(P-256, HKDF-SHA256)" do
    it "derives the RFC recipient key pair" do
      private_key, public_key = Age::HPKE::P256Suite.derive_keypair(HPKE_RFC_IKM_R.hexbytes)
      assert_equal HPKE_RFC_SK_R, private_key.hexstring
      assert_equal HPKE_RFC_PK_R, Age::P256.decompress(public_key).hexstring
    end

    it "derives the RFC ephemeral key pair" do
      private_key, public_key = Age::HPKE::P256Suite.derive_keypair(HPKE_RFC_IKM_E.hexbytes)
      assert_equal HPKE_RFC_SK_E, private_key.hexstring
      assert_equal HPKE_RFC_PK_E, Age::P256.decompress(public_key).hexstring
    end

    it "encapsulates to the RFC output" do
      shared_secret, enc = Age::HPKE::P256Suite.encap(HPKE_RFC_PK_R.hexbytes, HPKE_RFC_SK_E.hexbytes)
      assert_equal HPKE_RFC_ENC, enc.hexstring
      assert_equal HPKE_RFC_SHARED_SECRET, shared_secret.hexstring
    end

    it "decapsulates to the same shared secret" do
      assert_equal HPKE_RFC_SHARED_SECRET,
        Age::HPKE::P256Suite.decap(HPKE_RFC_ENC.hexbytes, HPKE_RFC_SK_R.hexbytes).hexstring
    end

    it "accepts the recipient in compressed form" do
      compressed = Age::P256.compress(HPKE_RFC_PK_R.hexbytes)
      shared_secret, enc = Age::HPKE::P256Suite.encap(compressed, HPKE_RFC_SK_E.hexbytes)
      assert_equal HPKE_RFC_SHARED_SECRET, shared_secret.hexstring
      assert_equal HPKE_RFC_ENC, enc.hexstring
    end

    it "normalises a compressed pk_recipient passed alongside the recipient" do
      compressed = Age::P256.compress(HPKE_RFC_PK_R.hexbytes)
      shared_secret, enc = Age::HPKE::P256Suite.encap(compressed, HPKE_RFC_SK_E.hexbytes, compressed)
      assert_equal HPKE_RFC_SHARED_SECRET, shared_secret.hexstring
      assert_equal HPKE_RFC_ENC, enc.hexstring
      decapped = Age::HPKE::P256Suite.decap(enc, HPKE_RFC_SK_R.hexbytes, compressed)
      assert_equal HPKE_RFC_SHARED_SECRET, decapped.hexstring
    end

    it "seals to a compressed key exactly like the uncompressed key" do
      private_key, uncompressed = Age::HPKE::P256Suite.derive_keypair("compressed-seal".to_slice)
      compressed = Age::P256.compress(uncompressed)
      info = "info".to_slice
      plaintext = Bytes.new(16, 7_u8)
      enc, ciphertext = Age::HPKE::P256Suite.seal(compressed, info, Bytes.new(0), plaintext, compressed)
      assert_equal plaintext.hexstring,
        Age::HPKE::P256Suite.open(enc, private_key, info, Bytes.new(0), ciphertext, compressed).hexstring
      assert_equal plaintext.hexstring,
        Age::HPKE::P256Suite.open(enc, private_key, info, Bytes.new(0), ciphertext, uncompressed).hexstring
    end

    it "rejects a 33-byte recipient whose x is not on the curve" do
      bad = nil
      (1..255).each do |x|
        candidate = Bytes.new(33)
        candidate[0] = 0x02_u8
        candidate[32] = x.to_u8
        begin
          Age::P256.decompress(candidate)
        rescue Age::Error
          bad = candidate
          break
        end
      end
      bad || flunk "no off-curve x found"
      assert_raises(Age::Error) { Age::HPKE::P256Suite.encap(bad, HPKE_RFC_SK_E.hexbytes) }
      assert_raises(Age::Error) { Age::HPKE::P256Suite.encap(HPKE_RFC_PK_R.hexbytes, HPKE_RFC_SK_E.hexbytes, bad) }
      assert_raises(Age::Error) { Age::HPKE::P256Suite.decap(HPKE_RFC_ENC.hexbytes, HPKE_RFC_SK_R.hexbytes, bad) }
      assert_raises(Age::Error) { Age::HPKE::P256Suite.encap(Bytes.new(34), HPKE_RFC_SK_E.hexbytes) }
    end

    it "rejects an encapsulated key of the wrong length" do
      assert_raises(Age::Error) { Age::HPKE::P256Suite.decap(Bytes.new(64), HPKE_RFC_SK_R.hexbytes) }
    end
  end

  describe "key schedule" do
    it "derives the RFC key, base nonce and exporter secret" do
      context = Age::HPKE.key_schedule(
        Age::HPKE::P256Suite.suite_id, HPKE_RFC_SHARED_SECRET.hexbytes, HPKE_RFC_INFO.hexbytes)
      assert_equal HPKE_RFC_KEY, context.key.hexstring
      assert_equal HPKE_RFC_BASE_NONCE, context.base_nonce.hexstring
      assert_equal HPKE_RFC_EXPORTER_SECRET, context.exporter_secret.hexstring
    end

    it "exports the RFC values" do
      context = Age::HPKE.key_schedule(
        Age::HPKE::P256Suite.suite_id, HPKE_RFC_SHARED_SECRET.hexbytes, HPKE_RFC_INFO.hexbytes)
      assert_equal "9b13c510416ac977b553bf1741018809c246a695f45eff6d3b0356dbefe1e660",
        context.export(Bytes.new(0), 32).hexstring
      assert_equal "6c8b7be3a20a5684edecb4253619d9051ce8583baf850e0cb53c402bdcaf8ebb",
        context.export("00".hexbytes, 32).hexstring
      assert_equal "477a50d804c7c51941f69b8e32fe8288386ee1a84905fe4938d58972f24ac938",
        context.export("TestContext".to_slice, 32).hexstring
    end

    it "uses base_nonce XOR the sequence number as the AEAD nonce" do
      # RFC 9180 section 5.2: the first message uses base_nonce itself, and
      # every seal advances the sequence number.
      context = Age::HPKE.key_schedule(
        Age::HPKE::P256Suite.suite_id, HPKE_RFC_SHARED_SECRET.hexbytes, HPKE_RFC_INFO.hexbytes)
      plaintext = "0123456789abcdef".to_slice
      first = context.seal(Bytes.new(0), plaintext)
      assert_equal 32, first.size
      assert_equal 1_u64, context.sequence
      assert_equal Age::ChaCha20Poly1305.encrypt(HPKE_RFC_KEY.hexbytes, HPKE_RFC_BASE_NONCE.hexbytes, plaintext).hexstring,
        first.hexstring

      second = context.seal(Bytes.new(0), plaintext)
      refute_equal first.hexstring, second.hexstring
      assert_equal 2_u64, context.sequence
    end
  end

  describe "SealBase and OpenBase" do
    it "round trips a message for a P-256 recipient" do
      private_key, public_key = Age::P256.generate_keypair
      info = "age-encryption.org/p256tag".to_slice
      plaintext = Random::Secure.random_bytes(16)

      enc, ciphertext = Age::HPKE::P256Suite.seal(public_key, info, Bytes.new(0), plaintext)
      assert_equal 65, enc.size
      assert_equal 32, ciphertext.size
      assert_equal plaintext.hexstring,
        Age::HPKE::P256Suite.open(enc, private_key, info, Bytes.new(0), ciphertext).hexstring
    end

    it "rejects a tampered ciphertext" do
      private_key, public_key = Age::P256.generate_keypair
      info = "info".to_slice
      enc, ciphertext = Age::HPKE::P256Suite.seal(public_key, info, Bytes.new(0), Bytes.new(16))
      ciphertext[0] ^= 0x01_u8
      assert_raises(Age::Error) do
        Age::HPKE::P256Suite.open(enc, private_key, info, Bytes.new(0), ciphertext)
      end
    end

    it "binds the info string" do
      private_key, public_key = Age::P256.generate_keypair
      enc, ciphertext = Age::HPKE::P256Suite.seal(public_key, "one".to_slice, Bytes.new(0), Bytes.new(16))
      assert_raises(Age::Error) do
        Age::HPKE::P256Suite.open(enc, private_key, "two".to_slice, Bytes.new(0), ciphertext)
      end
    end

    it "refuses non-empty associated data" do
      _private_key, public_key = Age::P256.generate_keypair
      assert_raises(Age::Error) do
        Age::HPKE::P256Suite.seal(public_key, "info".to_slice, "aad".to_slice, Bytes.new(16))
      end
    end
  end

  describe "MLKEM768-X25519 (X-Wing)" do
    it "has the draft sizes and label" do
      assert_equal 1216, Age::HPKE::XWingSuite::NPK
      assert_equal 1120, Age::HPKE::XWingSuite::NENC
      assert_equal 32, Age::HPKE::XWingSuite::NSK
      assert_equal "5c2e2f2f5e5c", Age::HPKE::XWingSuite::XWING_LABEL.to_slice.hexstring
    end

    it "derives a 1216-byte encapsulation key from a 32-byte seed" do
      seed = Random::Secure.random_bytes(32)
      public_key = Age::HPKE::XWingSuite.public_key(seed)
      assert_equal 1216, public_key.size
      assert_equal public_key.hexstring, Age::HPKE::XWingSuite.public_key(seed).hexstring
    end

    it "is deterministic with an explicit ephemeral seed and ML-KEM message" do
      seed = Random::Secure.random_bytes(32)
      recipient = Age::HPKE::XWingSuite.public_key(seed)
      ephemeral = Random::Secure.random_bytes(32)
      message = Random::Secure.random_bytes(32)

      first_secret, first_enc = Age::HPKE::XWingSuite.encap(recipient, ephemeral, message)
      _second_secret, second_enc = Age::HPKE::XWingSuite.encap(recipient, ephemeral, message)
      assert_equal first_enc.hexstring, second_enc.hexstring
      assert_equal 1120, first_enc.size
      assert_equal first_secret.hexstring, Age::HPKE::XWingSuite.decap(first_enc, seed).hexstring
    end

    it "round trips a message" do
      seed = Random::Secure.random_bytes(32)
      recipient = Age::HPKE::XWingSuite.public_key(seed)
      info = "age-encryption.org/mlkem768x25519".to_slice
      plaintext = Random::Secure.random_bytes(16)

      enc, ciphertext = Age::HPKE::XWingSuite.seal(recipient, info, Bytes.new(0), plaintext)
      assert_equal 1120, enc.size
      assert_equal 32, ciphertext.size
      assert_equal plaintext.hexstring,
        Age::HPKE::XWingSuite.open(enc, seed, info, Bytes.new(0), ciphertext).hexstring
    end

    it "rejects a wrong recipient seed at the AEAD" do
      seed = Random::Secure.random_bytes(32)
      recipient = Age::HPKE::XWingSuite.public_key(seed)
      enc, ciphertext = Age::HPKE::XWingSuite.seal(recipient, "info".to_slice, Bytes.new(0), Bytes.new(16))
      assert_raises(Age::Error) do
        Age::HPKE::XWingSuite.open(enc, Random::Secure.random_bytes(32), "info".to_slice, Bytes.new(0), ciphertext)
      end
    end

    it "rejects wrong sizes" do
      assert_raises(Age::Error) { Age::HPKE::XWingSuite.public_key(Bytes.new(31)) }
      assert_raises(Age::Error) { Age::HPKE::XWingSuite.decap(Bytes.new(1119), Bytes.new(32)) }
      assert_raises(Age::Error) { Age::HPKE::XWingSuite.encap(Bytes.new(1215)) }
    end
  end
end
