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

# MLKEM768-P256 (HPKE KEM 0x0050) known-answer vector: the base-mode entry of
# filippo.io/hpke `testdata/hpke-pq.json` at tag v0.4.0 (file blob
# d58e79b26a6f6d026769bdb33aa3c2fa2290b453, the vectors published through
# hpkewg/hpke-pq#44, BSD-3-Clause) with kdf_id 0x0001 and aead_id 0x0001. The
# KEM outputs do not depend on the KDF and AEAD, so the encapsulation and the
# shared secret pin this suite's seed expansion, ML-KEM-768 encapsulation,
# P-256 ECDH and combiner against that independent implementation. The key
# schedule values use the vector's own suite_id (its AEAD is AES-128-GCM):
# base_nonce, exporter_secret and the export are AEAD independent, the AEAD
# key is not (16 bytes there, 32 here), so the key is deliberately not
# compared here.
HPKE_PQ_IKM_E = "93f347b9b3d83b860c47c6abc515490bf0d50775db3ebb660ecaf9ae5d6c3094" \
                "41bc577accfd8e9d87791ae51b05b01ac8727672c01f71776d0698b02a8059f4" \
                "6a17533a410438058744866e0ff78b7220d4ce4d96e130d30b65eb35011ed134" \
                "a5c606031a8e93afa8a760b491fbc084b0622a28d430f3211b14b340396616dd"

HPKE_PQ_SK_R = "dfa3a04d54a0ec2f7edec57185e3df94063855fc7af64f25b815417a2c6eb0e4"

HPKE_PQ_PK_R = "ecab6a5f147046838ef641bf65f52fcce29e6130038573128e839a1ad7cb1a35" \
               "a9c95c3a41d7464b365a3043b17a153c6a09382c580fcec41f38940d33630963" \
               "6c775bb20461f9814be668deea4d07623f545241445b72bc15125c8b90a7c41c" \
               "da17292f93ab55659fdeab787340011e5c3de9e4a699660ff5256db96224b258" \
               "6fecf6475fa76bc0978fd25b1099603053f48023baa119074011e01ca3f92a09" \
               "ca088c2a9af0697416e661eebc46a2069c31042c570678cc229f6e502121112f" \
               "4a148acc59990d6c378db26f97398bd2929a19d0c50b5713400b70f9d50c7938" \
               "8510c13bdf975f4b4c60f7fa643f059afaa580b61975fd59aa98b4c5f2cac342" \
               "2b9f89f73d14a18a15942a5567c4baa09359a45d1ed35177959bbfe196c7314f" \
               "95f0a40d24c6668b10de95a7e08cafb46873c99611bbdb8e1d5cb0c8c2beff0b" \
               "41fae1000ec9cea1032a3a6838c3605397d59fb28c9975aa5f958725598a0c82" \
               "b788f7fa22dd741a0e673497617043374e47f69903c891f47787ad069132a93e" \
               "b6f9b15ff9923318a5c382c0fc7b432d8a00652197941684a9567a92515c71da" \
               "a8daf80f2e425488f88bffea0ca2a6c682d8aa68264ef00241f0ba62e2d529ad" \
               "d964129997f51a4a0d195b6d5b0c31634ae81cad7fa53442c76646a996b60c3e" \
               "5f1818fdfa1895c0aa8cf393f91baeef237861e48bbb236c3460b949800ae4c3" \
               "255454582a04abc3777c94f3ba0f3a4b4309024d117e5a3597e53a6655e17524" \
               "805dbb4386af689609310f8c85c101bcbdca7c9fbec251a4f62e18b839bf46a1" \
               "da5034a8887683a2b56133b7909665c5a097b7f40be725131156396bd60ff602" \
               "1f17672795a375eefc66ce667e2d861a03242a2c67ab845301b2882cc62b54ba" \
               "040a425611f8599744b741e55643bbeb0851b30ba7ca922d0078407396272355" \
               "ee3c08a91670f2b8488b3c9c8791778a000aa263a75322831468679f79557886" \
               "3e67e149ccab053b39497be4ca149133a2e91cabc8390119900fda90d7b2413d" \
               "a2bcd9d244600178b7164446fb3a3dc433a415a8001085b45bbad32843835464" \
               "999717ef180f51fc8660e63b400c957c609dc2bb6e43326fb33ab6c6c66dfe78" \
               "a70bf5394c9262d65a395f857989854b95f99481d1862a5a3b5555ab9d44b1cb" \
               "0bc9df89395b192bf4c43dde2bbb610850c6024c8591a7e6933746921421575d" \
               "703a45e2bc08f86376c2a1cb2d133cf0346ccaeaadb81929c2d6126091c06ca8" \
               "1f95e413507b91e0f0cf548a5e79c344fd962c56c895238395abfa90bb27b7b6" \
               "46707120a894c3c947411ba11255f5a6a032cb3dbd06b80d1229e9dbcaa3fc84" \
               "fe65561c3c4a8333cb7d1b4df823466041123fb604c14349ff8bc4b02ba1de71" \
               "303cb99cfb3649f16703cea12780688cab0529a4a8cf1b09b5ed705231964a74" \
               "622718248be25234add881a02a7572cb5ded432ef95a078f626c0006a0a0cc4e" \
               "7992b08b52c552d80b1c71c3906b32ae52974b10447cf6ac6dc3a3dd53151611" \
               "288dac5dddd98679b611d0c805d48aa5069451a03c3e9e880228e581901a5cc4" \
               "5c34cfc1cd258a7f7a10b90c281dd3da315a0b3a5c9669f3640c27d33028f922" \
               "764585f8ae61cd138197f7f30615fcf00c2413dd168044c9a4e65e5f68e93f4b" \
               "04edadc409f9fdbacde2f03203b08d8f35d316fc7e0a2fc57799c2ca8332a514" \
               "c58c4260f57f980a241a6f98942c92c8c90f33541460657dde1040a84055924a" \
               "69"

HPKE_PQ_ENC = "ed5b96e04d48095bed5a54589775ee4979362198c7727fdcd62fbd6d0d4552aa" \
              "5ae2a30283049bcbde84dd6e4c8a330bdf9ccf04190fbde2c63c0c9026740d5d" \
              "00750e4c6244ac0e7b6a6edb8782f0ac040b4161d3a9f6500ffd1cfe6e93298c" \
              "caae1dc04a6519f52d96e43c4e7477cbdefdd17b65e002e2b04d1f3d5715dfa3" \
              "a0014faba0eee73a2f30d9a71dfa4ef9a0a37ee45a7f67c9209efff17badd21d" \
              "452bbae583b046a602614ffe168bdd8ec27048dc5d95f58f8b70134c16128281" \
              "6dffbf9f88db63f28b39ed958cae9b5ea26f0ee54927d1483b644f338be3cb6b" \
              "20157fd4b91b4fa7266b32bacbd73e12afe877181d0123f02212902b1eb436c0" \
              "970c395355ce6d92568014da811cd369ac68cb3d4be48318a2072965358bf079" \
              "9f1320ee1a98268d8a5796c965bbc19d8b5ec7322e5390bd93aa85103e4dfbe3" \
              "5f16331afa21a128c62a0f9bdd04e321d266187413263fdc40522ca665df0272" \
              "ac2a0418b692148fc3c2aa9273aaf424f9ddff17fb714e40be0595e6f3cc2d4e" \
              "82732622ef545218ddbde8b902ff2df9150dd4a3d6af2300f57e9b72b6eccf95" \
              "bfe26ced55081e01d4723a81abd0f00d44a40020d85d9c7c73ad4b129f7ebbba" \
              "4d6c57e6251c58e824b47624e2e2a78c734cf21e76f0d7faaceba8b7b1ad1d66" \
              "3d8edc09b20d475fe79c6947f6a56fa371bb0c80625ba85fe475812137e21670" \
              "9fe99bb1a8d63ea38b34c89c1bde2b8685b146bf185537e53df86bae6dad3950" \
              "fc946fd47893f48fdd1066a5fef1aeeb75144f0966717e12b092fd96a30503d7" \
              "ffb84d1125bfb6422f296c1ef82701e5cca93a79a440a4b29a9de5961b582237" \
              "fb7d71e5380df2bb8861c5dc2c6bead3ba60a35f6104bb50481e1436cac28287" \
              "98011b9ba20a39017576be7a49559a3eb9b1212bfede28f72beffe5b40254df4" \
              "90ce0cbcc9110159d24cbe6b48227c5d0bc91c70d7f5204693122d06abee77b9" \
              "9fce86e12c51e6a460d5b47a0f19dfc5e0b6fbdb454abd151efbea1bc5140744" \
              "05497308a7278da302e9f64b033f78df23a31ecf071bf1f9cb30d9a7ea1cc87d" \
              "d0066f3c1aaa0222caa580f8333ddffbdcb795da1869882ba55497b33ea610e3" \
              "8031de9923e1ef1f2cd48af494507a7765c7e67734e81a4d3683823dc7d15e83" \
              "64280f255b8bdc7972c6d5f1385d11ea8bd5d7225fc5987a3a6d65bcd20b5334" \
              "fb7036785950dda89bbcfd337ac286d87bf5447f3c7d16930a07995236970a65" \
              "acb5c0cb56cb6294046296711b7bf3d7c1d40d26efb9550a50d653cea6844caf" \
              "567dde9e78786b91a21eca728ef80f4b066962edd50144f2a0e7f7a36934a6ad" \
              "42ccb51bfe75c66839af77456a126d71f09b40640fbc3eca319b16c525f422fe" \
              "fc83e4a2c9c2ae18f1c967a77660dc3acb57bc12e1f6692fdf1ee034fe8e0f58" \
              "08143c4f342c5e6a37c520dc3a4c14e77ffe260e1027ec91bb4682417cfcd505" \
              "b5c45e01e1532e8925eeeaa48ab5fd80e28dad7034aab8afdf96c6234842aca0" \
              "04f0aced6022c4e2f067b928d4908de20aa3f2d14307bacc6ec685b026858d06" \
              "f5e98da3f120d5e8ab830248c49c3c4a4f0830298100999cbae5419d5ef0e557" \
              "f0"

HPKE_PQ_SHARED_SECRET = "3688931682c215e9e06ad620eba7faa70dd0d38081b4ea3d5b636ee062578991"

HPKE_PQ_INFO = "3466363436353230366636653230363132303437373236353633363936313665" \
               "3230353537323665"

HPKE_PQ_SUITE_ID = "48504b45005000010001"

HPKE_PQ_BASE_NONCE = "3285a52336faa9bd2d1dc154"

HPKE_PQ_EXPORTER_SECRET = "1109e3cdb4b327d00442091b96fdcf11d589d7b51485eaeef46a1969eb78d3ff"

HPKE_PQ_EXPORT_CONTEXT = "70736575646f72616e646f6d30"

HPKE_PQ_EXPORTED = "8ccc068f1e0364d9dfcd6f138f0f964e7d30275fa300548bd45b4022dc884851"

module Age::HPKE::MLKEM768P256Suite
  # The known-answer vector drives the encapsulation from its pieces, which
  # needs the combiner that `encap` only calls internally.
  def self.kat_combiner(shared_mlkem : Bytes, shared_p256 : Bytes, ciphertext_p256 : Bytes, p256_public : Bytes) : Bytes
    combiner(shared_mlkem, shared_p256, ciphertext_p256, p256_public)
  end
end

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

  describe "MLKEM768-P256 known-answer vector" do
    it "expands the vector seed into the vector key pair" do
      key = Age::HPKE::MLKEM768P256Suite::PrivateKey.new(HPKE_PQ_SK_R.hexbytes)
      begin
        assert_equal HPKE_PQ_PK_R, key.public_key.hexstring
      ensure
        key.wipe
      end
    end

    it "encapsulates with the vector randomness to the vector output" do
      # The generator's testing randomness: the first 32 bytes are the
      # ML-KEM-768 message seed, the rest are P-256 scalar candidates of which
      # the first in range wins.
      randomness = HPKE_PQ_IKM_E.hexbytes
      message = randomness[0, Age::MLKEM768::MESSAGE_SIZE]
      scalar = Bytes.new(0)
      offset = Age::MLKEM768::MESSAGE_SIZE
      while offset < randomness.size
        candidate = randomness[offset, 32]
        offset += 32
        if Age::P256.scalar_in_range?(candidate)
          scalar = candidate
          break
        end
      end
      assert_equal 32, scalar.size, "the vector randomness holds no usable P-256 scalar"

      recipient = HPKE_PQ_PK_R.hexbytes
      mlkem_public = recipient[0, Age::MLKEM768::PUBLIC_KEY_SIZE]
      p256_public = recipient[Age::MLKEM768::PUBLIC_KEY_SIZE, 65]
      ct_mlkem, ss_mlkem = Age::MLKEM768.encapsulate(mlkem_public, message)
      ct_p256 = Age::P256.uncompressed_from_private(scalar)
      ss_p256 = Age::P256.shared_secret(scalar, p256_public)

      shared = Age::HPKE::MLKEM768P256Suite.kat_combiner(ss_mlkem, ss_p256, ct_p256, p256_public)
      assert_equal HPKE_PQ_ENC, Age::HPKE.concat(ct_mlkem, ct_p256).hexstring
      assert_equal HPKE_PQ_SHARED_SECRET, shared.hexstring
    end

    it "decapsulates the vector encapsulation to the vector shared secret" do
      key = Age::HPKE::MLKEM768P256Suite::PrivateKey.new(HPKE_PQ_SK_R.hexbytes)
      begin
        assert_equal HPKE_PQ_SHARED_SECRET, key.decap(HPKE_PQ_ENC.hexbytes).hexstring
      ensure
        key.wipe
      end
    end

    it "schedules the vector shared secret to the vector exporter" do
      context = Age::HPKE.key_schedule(HPKE_PQ_SUITE_ID.hexbytes, HPKE_PQ_SHARED_SECRET.hexbytes, HPKE_PQ_INFO.hexbytes)
      begin
        assert_equal HPKE_PQ_BASE_NONCE, context.base_nonce.hexstring
        assert_equal HPKE_PQ_EXPORTER_SECRET, context.exporter_secret.hexstring
        assert_equal HPKE_PQ_EXPORTED, context.export(HPKE_PQ_EXPORT_CONTEXT.hexbytes, 32).hexstring
      ensure
        context.wipe
      end
    end
  end
end
