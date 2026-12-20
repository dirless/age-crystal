require "./support/minitest_helper"
require "../src/age/rsa"

# Known-answer vectors for Age::RSA.
#
# Provenance: python3 with `cryptography` generated a throwaway 2048-bit RSA key
# (public_exponent 65537), and a small Miller-Rabin script of mine generated the
# 512-bit and 528-bit moduli `cryptography` now refuses to create. For each
# vector a scratch script OAEP-encoded the message under the label
# "age-encryption.org/v1/ssh-rsa" and the fixed seed below (SHA-256 label hash,
# MGF1 with SHA-256), then computed pow(int(EM), e, n) with CPython's bignums and
# wrote it big endian in exactly k bytes. Age::RSA.oaep_encrypt has to reproduce
# those bytes, which pins both the OAEP encoding and the Montgomery
# exponentiation.
RSA_LABEL = "age-encryption.org/v1/ssh-rsa"

RSA_E    = "010001"
RSA_MSG  = "00112233445566778899aabbccddeeff"
RSA_SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

RSA_N = "c781f707b822bd44993463a78ce088b9dcb3d1893adab4221a3b02dca2c45434" \
        "2bd5d85ed052d68b1b78c34ecf3f99bee3314bfbd7b73ca98d3136a898b8d0e735" \
        "87046dc4a5e880a24f2823ced98393c18a4c5b2dcf2fdc2b163e6da6d326dad2" \
        "ba3ae015d9e761e4495fc01168790ec9828b85c7ec406a6ba16246bc561b6d9c" \
        "aa7a8778269b4d0157775e6567e70f68c33e45ec9d8d239404b9967661dd43b5" \
        "c1740f1c5abb5ead9b612e1c451039a44305f7aaae05227788e017158226bd9f" \
        "6f85823da356230484389fac3073dc8a96e6fd744b5f078571e8d4c6a36a4fcc" \
        "1d75258897a6f643a21168ef773061f09c20e97b4860266fbf08d9aacda547"

RSA_CIPHER_E65537 = "1a4d3dcb936f5fdc53c43723a5c2cfad23a6e90c305b3ce3512642e97ad72241" \
                    "a847af78b3ca39d50be452b5ffba8fca6b5b40952898aa5494e56faf8371e6533" \
                    "5cb569410eae415fd030ffa9e7a5db9960255e56dafa534fb3786be29057e46a" \
                    "efa1559537178c3767f3e7665b56f0807ad301cce82df75c28df0ad886d5e346" \
                    "9e186b988d355ed615f89d3d23cadb4793226446f9bef9b851dd882d9f23a1fb" \
                    "0ee0541b05e9b039b2bdcb049bac431183bbf56490403e177abcd9f7b0a4f126" \
                    "cd3f4bc227a0bfab661fba0c6744554ea692ca49c117ecbe0b7fc5987fb86f10" \
                    "68086bb13bacd78aa099e1b7b275833344bfdde41b63081c4424578e0e29d3e"

RSA_CIPHER_E3 = "a80bb484d18e191934c093f5db1839ba036156b8f5a5f45d9e297267f19b47b39" \
                "244b1d33ba5a9ec600362d62e0f76e36e1556edd8e1d1ba5d875d0a0b2135cd2" \
                "182f75372c6557f854fc92225d2024f8c0eed7a9ef9ab2ccbaac89d28e6e5c4e" \
                "378f2b6ce7988ffa67ec00d3c7886c80cb0d5dc2f4e3f19b2dfe6609d55dd693" \
                "9152caa48707bafcd2dc83a48434d653324e0267dca17a8b252635bc842bd3a9" \
                "43b6c02d01642865f27d29370f200c0e300c97057d623d872b21d45ebfc853da" \
                "1e4fb096d548c1585acdb243c1b962360ba9efbce154b7fa54f25bc8b931e4b7" \
                "0f7992f6aa92fb2f8fd8b2d0ec4b016f825b3766e2d8e85c4925b31cabfcbed"

# 64 bytes, 512 bits: the smallest modulus the module accepts.
RSA_N_512 = "98153d6288955c8202bb8d6cf721cf85d024866e28dda77eda20d50485be841a" \
            "1a2999151048234679a552b085f8221d677d1ba6945d4ad8db02d70679326987"

# 66 bytes, 528 bits: the smallest modulus that fits an OAEP-SHA-256 message.
RSA_N_528 = "af28582ac6e74d68726c86d2baa7afbe705596e5c0e021c5d4166d5549a7b9eb" \
            "3be9347817154b2616c3a03dadea260c1ff5de8b44f79b03e46ca8c95816f1ae" \
            "e621"

RSA_CIPHER_528 = "0774156cce524ffbd364861ac2444fa4cb3a6da62c100d2c0d14ed7bc302105d" \
                 "a7b7c9bbc0eb39a27fa4be42d76e675c98b22c3e5b607afe32ccbeb8e28ca7fa" \
                 "8eec"

# A 768-bit key (a 96-byte modulus), the smallest size that clears MIN_BITS and
# still leaves room for a 16-byte message: k must be at least 2 * hLen + 2 + 16.
# Provenance: a throwaway Python script generated p and q with Miller-Rabin,
# derived d = e^-1 mod lcm(p-1, q-1), OAEP-encoded RSA_MSG under RSA_LABEL and
# RSA_SEED with hashlib, then computed pow(int(EM), e, n) with CPython bignums
# and wrote it big endian in exactly k bytes. Decryption has to walk that back.
RSA_N_768 = "b2784e90b15ffbe6adcf252d763de1c888c042c8a891a0d385098295f9cecfcb" \
            "4f02ec6dab68fa8b9fe7578a7c509707a2ece6259cf76e9a1dd37fa408ed7502" \
            "5a6ca420e493397ed42efa9d0d57d4cc1bd8f134cf11c871559a344c34d2646d"

RSA_D_768 = "0523266bced74afa806d528e24f5b20ea2351a9709172c107aa763ed6a43f442" \
            "4f736f97d693ce867f635ae73f1dd8c310a58caedc7fc2cc9a35f429d9afa2d0" \
            "8cb8de8bbf9b7550541770dfb1e2a5791305097c2fe1a1fa75f183ea97bfe377"

RSA_CIPHER_768 = "20c39f653fabaa31307dc9883ff99c5b53d72f45e53c0c0a186cea19fca346b3" \
                 "7666448a74e2f02f8f6e70c5914faf7b3cb2f7db13f1ec20731ae34e981ed16a" \
                 "ddb591850693445469d7c14db78c5847eba858a144abb3af9675f3b81458bbe3"

# A 527-bit modulus: 66 bytes, the smallest size that fits an empty OAEP-SHA-256
# message, with the top bit clear so the Montgomery setup cannot use the single
# subtraction it uses for real keys. Provenance: the same throwaway Python script
# (Miller-Rabin p and q, d = e^-1 mod lcm(p-1, q-1), hashlib OAEP, CPython
# modexp), regenerated until the product came out below 2^527.
RSA_N_TOP_CLEAR = "5492e447f5506f0569312013f065840fcdbf130674903064db8495f5082c2578" \
                  "3473a4e75ab628c2dbed9c3e83c5ec0c95b71f99efb7c242c37b4dee71a4d9b2" \
                  "9267"

RSA_D_TOP_CLEAR = "41572fa96c9d14f940392508629d7bb75e0536a4b11fc953d2c98fb5bcf7a687" \
                  "44530c97cf0b74a3eb189e23f2d9cf981b5a6eba8c7fe7e22d49a61a3d1df379" \
                  "7759"

RSA_CIPHER_TOP_CLEAR = "2ee1014ff96d5de42ae294a80e574718a67762d2cfe0431724871764db9f4e2b" \
                       "401f52638b1ad690841d51c482890b811e10915028138d8e152acda4ea623c57" \
                       "044d"

# 1024-bit and 2048-bit keys from a throwaway Python script: OAEP-encode
# RSA_MSG under RSA_LABEL with RSA_SEED, then compute pow(int(EM), 65537, n)
# with CPython bignums. Decrypting these exercises the constant-time 4-bit
# window (and, with the CRT parameters, the two half-size exponentiations)
# against an independent big-integer exponentiation.
RSA_N_1024 = "e89a3e41d4217f7d1c6d77dee4d0453b78fb5524c8de60995e9892020100ce60" \
             "6896a8a31a7af33484a9bfeb9aad6db8f8b7a863a41e4229cf14ba3c875142a3" \
             "8172d2f60294629768730c2fb29df2760de97a85907edfa6c93f7100c690529c" \
             "7c2d2893e353fbca80b2742b3a38bb6faa80b3c3f306b71a8908841b32ee06d9"
RSA_D_1024 = "22e0b60322eedef200a83d7833b1332066d4b100b209fe4c210e199ea94dd8a4" \
             "462a8920e3e099c53f3b40e6f02b9f2f44442dc0bb243a6190869822695bfaf4" \
             "c64d5e0a1e2b5ae07d85793162b5866ff8928d4e06f659b53b249369285a5a95" \
             "efafaa70e0ce2597d2b8de9ac6c755366420c6e9526823e9ce1c8466ae295801"
RSA_C_1024 = "26be770a69116493d3c7143e4b73b725b80cb3db6ef1de29ff273f65293d2283" \
             "20b799a87b78cc30ac026167759b6e99b1e5cb1a4ab304a5b0944106a97bb2e3" \
             "2f51e9134fbd310788b4dc33ca46aab40479a2853f661ebeb365c24a7e67edb2" \
             "cb759eb56ee57d34792bbeb8a6e3942b756eaad60ee2c8e4268a658c36d22314"
RSA_P_1024 = "f74375205dd31a03b1ba947574abccaf102950d761d1f39271e86bc32618048e" \
             "4d11e05f4f1c66c7e0353db6265c8f7dfaf95638b2b05f5fd7ed80ef50371b01"
RSA_Q_1024 = "f0d22ca362e9a2820a8020a4ce08d579e8316f31cf3749320af6e10988196765" \
             "28feba29b59d0a012f97eea51438cedf48f67f1ee5f4979b60d5c19f6e8723d9"
RSA_IQMP_1024 = "ceb2517f2d6b3014c2569d544a658493b96d860f4b1b947a69039e4d362e4c19" \
                "cba8581f87b9013ff7de2e7ef9630b3489c07ca25ed6c1fcf231a7920ac20b68"
RSA_N_2048B = "bef58ee38b2a7670a74bfda3f010237321e24c015b2e97d72a19922d4605cb12" \
              "51748ee4129efb4982222d66defce1d986bd89db22248df9a0f7cb06854bff91" \
              "f4853476a579fec40d01ce840c9280f6edaacc50db593031a288e787db7b2612" \
              "c00bb0881033db923999bc8c250eb2b454ee284f2043877d0204fd069865c5d0" \
              "9a3affa40f38b7a6d2090f0bc99dd2c37a1693d3e72d2f4080937b373ff7bb6b" \
              "f94d5edf75577a43b6d27af1726122bf0a3f0bce33f577567e4ead37a195a9b8" \
              "f9a6fe5e879f49d44f471d775bdb45d1667ba530effa8d8885b2f2e2909ae3f0" \
              "d7614183a5c2c8ac76b08f5d59cefbd335e34e02b607b0029e3ad5617b385ad1"
RSA_D_2048B = "05bc794c5b33d801a3a4e410f6a1d02421e7c5acb76bd0e28515e6398c999948" \
              "b595b0c27d24b5710c830650c970adeacb8cb4b01678794dff0887dac19fa4cf" \
              "b79956181cf9c0836c789a16dc0c7d3f42fdc1cc1eaab13341d4a6fa8271fd3f" \
              "76f162f37e0e70bc15c033d5148fe5225c4d6dd1e2aae4a3b159d657f50aa999" \
              "d5edfc2c0669d436d9cf342c197ee080b05ae55227e6f66ae5f4d469537238d5" \
              "b1b89bc2cdcb0fc001cb5bfbc41056c0270aaaf9a3494681d2df4812c9ec0b93" \
              "d4d9396a70ad20ebac44bd895441b21aa999831d818d4765d97982df1be3ad7c" \
              "eab66ba6fed54553bf56275fc33295b0f5fd80beefdfc1a2e699b42ef25ead39"
RSA_C_2048B = "a224927b71b0d326fac887ff269cd6f6af656962079e21332fe5b00f2cdda2f8" \
              "1586db80670e349306e89a3eacca7253d6327b4d15a60a5dfc98c8d0209fcc02" \
              "6e7c13eafa2a71e1a292334136006b141be2f5181a131f6bf42cf50b3ae41656" \
              "3bb0e6ab13b8add0bf52fafd97a6e65987a0d641fce7d5e9845002809a322f48" \
              "891174c6bedd26533a0b9a9daa197a0f0adfcfa917c0f4c3e90b4a34957751ef" \
              "c03ed8dcde919a9790417a5d0475e6189982d60c241613f741ffe2688c947ca3" \
              "ba6969b738a09cd66667e61bbd48eae4957a33f6127fca7b81889cf7558c8715" \
              "25b6f4d6ef6291a322e7446893a6a76d5aa4d2717d51baba8a356af15511d66a"
RSA_P_2048B = "ebbbbdb44bc911b932ffe514e3f0b02d9651432f4c12a0dc310d2f4fbe692307" \
              "239eb9672edd59f618af77a0a6a4c864af81e35bbf2da28f04a10efa42b0c3b4" \
              "0c0543154ee2037ca993b9e8f3d461d106eb3f478b8c8102809fb1d9922e6706" \
              "e7283a986272248b8afb223e6e32ff64a68fa0bd9178ae381a6a320cb57f1a7b"
RSA_Q_2048B = "cf6061d675c78ef40888418c6581878d05b89d0e097d6dfcc09b0dfc81024aba" \
              "ac76e267577c7086fae473591cb12688c2ec0e502dd5ba8ac907d3e4833234aa" \
              "1b5ab26682eaaab6ae0e5a8804a1c2ece7fe6740c6fb944f1e09eedb8e24873d" \
              "4f3c727e0e23743aab22e97280d8d089d28a05fc2796df7664b368620d087423"
RSA_IQMP_2048B = "80f3b0a85aa0e19151ddf183771f5825a8c5db0fbc982451f37fb0acb002de39" \
                 "27ec8751ca9376d6390b1e72824529cd0859ea4162eced641b48d1f4dae99e00" \
                 "ef7b52fca3e4d255d9fe4116ac43cc45e0cbf84b156da444c70af542e2a940d2" \
                 "6006caf90bd292398518657c09988b89e7af96ef728602c685b7f457602ceb29"

private def rsa_hex(value : String) : Bytes
  value.hexbytes
end

private def rsa_zero_prefixed(value : Bytes, zeros : Int32) : Bytes
  padded = Bytes.new(value.size + zeros)
  value.copy_to(padded + zeros)
  padded
end

# MGF1 with SHA-256 (RFC 8017 appendix B.2.1), written out here so the spec does
# not take the module's own masking on trust.
private def rsa_mgf1(seed : Bytes, length : Int32) : Bytes
  output = Bytes.new(length)
  counter = 0_u32
  offset = 0
  while offset < length
    input = Bytes.new(seed.size + 4)
    seed.copy_to(input)
    IO::ByteFormat::BigEndian.encode(counter, input[seed.size, 4])
    digest = Age::SHA256.digest(input)
    take = Math.min(Age::SHA256::DIGEST_SIZE, length - offset)
    digest[0, take].copy_to(output + offset)
    offset += take
    counter &+= 1
  end
  output
end

# Masks *db* (lHash || PS || 0x01 || M) with a fixed seed into a k = 96 byte
# OAEP block, so a spec can feed oaep_decrypt a block with a chosen defect.
private def rsa_oaep_block(db : Bytes) : Bytes
  seed = Bytes.new(32, 9_u8)
  db_mask = rsa_mgf1(seed, db.size)
  masked_db = Bytes.new(db.size)
  db.size.times { |i| masked_db[i] = db[i] ^ db_mask[i] }
  seed_mask = rsa_mgf1(masked_db, Age::SHA256::DIGEST_SIZE)
  block = Bytes.new(1 + Age::SHA256::DIGEST_SIZE + db.size)
  Age::SHA256::DIGEST_SIZE.times { |i| block[1 + i] = seed[i] ^ seed_mask[i] }
  masked_db.copy_to(block + 1 + Age::SHA256::DIGEST_SIZE)
  block
end

describe Age::RSA do
  describe ".oaep_encrypt" do
    it "matches the pinned 2048-bit vector for e = 65537" do
      ciphertext = Age::RSA.oaep_encrypt(
        rsa_hex(RSA_N), rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))

      assert_equal 256, ciphertext.size
      assert_equal RSA_CIPHER_E65537, ciphertext.hexstring
    end

    it "matches the pinned 2048-bit vector for e = 3" do
      ciphertext = Age::RSA.oaep_encrypt(
        rsa_hex(RSA_N), rsa_hex("03"), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))

      assert_equal RSA_CIPHER_E3, ciphertext.hexstring
    end

    it "ignores the redundant leading zero byte of an SSH mpint" do
      modulus = rsa_hex(RSA_N)
      padded = Bytes.new(modulus.size + 1)
      modulus.copy_to(padded + 1)

      ciphertext = Age::RSA.oaep_encrypt(
        padded, rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))

      assert_equal RSA_CIPHER_E65537, ciphertext.hexstring
    end

    it "returns the OAEP block itself when the exponent is 1" do
      # EM^1 mod n is EM, so the padding the vectors only see through the
      # ciphertext can be unmasked and read directly.
      k = 256
      message = "sixteen byte key".to_slice
      seed = Bytes.new(32, 9_u8)

      em = Age::RSA.oaep_encrypt(rsa_hex(RSA_N), Bytes[1_u8], message, RSA_LABEL, seed)

      assert_equal k, em.size
      assert_equal 0_u8, em[0]

      masked_seed = em[1, Age::SHA256::DIGEST_SIZE]
      masked_db = em[1 + Age::SHA256::DIGEST_SIZE, k - 1 - Age::SHA256::DIGEST_SIZE]

      seed_mask = rsa_mgf1(masked_db, Age::SHA256::DIGEST_SIZE)
      recovered = Bytes.new(Age::SHA256::DIGEST_SIZE)
      recovered.size.times { |i| recovered[i] = masked_seed[i] ^ seed_mask[i] }
      assert_equal seed.hexstring, recovered.hexstring

      db_mask = rsa_mgf1(recovered, masked_db.size)
      db = Bytes.new(masked_db.size)
      db.size.times { |i| db[i] = masked_db[i] ^ db_mask[i] }

      assert_equal Age::SHA256.digest(RSA_LABEL.to_slice).hexstring, db[0, Age::SHA256::DIGEST_SIZE].hexstring
      separator = db.size - message.size - 1
      assert_equal 1_u8, db[separator]
      # PS pads the block with zeros between lHash and the separator.
      assert_equal 0_u8, db[Age::SHA256::DIGEST_SIZE]
      assert_equal 0_u8, db[separator - 1]
      assert_equal message.hexstring, db[separator + 1, message.size].hexstring
    end

    it "is deterministic for a fixed seed and fresh otherwise" do
      modulus = rsa_hex(RSA_N)
      exponent = rsa_hex(RSA_E)
      message = rsa_hex(RSA_MSG)

      first = Age::RSA.oaep_encrypt(modulus, exponent, message, RSA_LABEL, rsa_hex(RSA_SEED))
      second = Age::RSA.oaep_encrypt(modulus, exponent, message, RSA_LABEL, rsa_hex(RSA_SEED))
      other = Age::RSA.oaep_encrypt(modulus, exponent, message, RSA_LABEL, Bytes.new(32, 1_u8))
      random = Age::RSA.oaep_encrypt(modulus, exponent, message, RSA_LABEL)

      assert_equal first.hexstring, second.hexstring
      refute_equal first.hexstring, other.hexstring
      assert_equal 256, random.size
      refute_equal first.hexstring, random.hexstring
    end

    it "leaves a caller-supplied OAEP seed intact" do
      seed = rsa_hex(RSA_SEED)

      Age::RSA.oaep_encrypt(rsa_hex(RSA_N), rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, seed)

      assert_equal rsa_hex(RSA_SEED).hexstring, seed.hexstring
    end

    it "encrypts an empty message into the smallest usable modulus" do
      ciphertext = Age::RSA.oaep_encrypt(
        rsa_hex(RSA_N_528), rsa_hex(RSA_E), Bytes.empty, RSA_LABEL, rsa_hex(RSA_SEED))

      assert_equal 66, ciphertext.size
      assert_equal RSA_CIPHER_528, ciphertext.hexstring
    end

    it "accepts the 512-bit floor, where OAEP-SHA-256 has no room for a message" do
      # RFC 8017 section 7.1.1 needs k >= 2 * 32 + 2 = 66 bytes, so a 64-byte
      # modulus passes the range check and then fails on the message length.
      error = assert_raises(Age::Error) do
        Age::RSA.oaep_encrypt(rsa_hex(RSA_N_512), rsa_hex(RSA_E), Bytes.empty, RSA_LABEL, rsa_hex(RSA_SEED))
      end

      assert_match(/message too long/, error.message.to_s)
    end

    it "fills the message field to the last byte it has" do
      modulus = rsa_hex(RSA_N)
      exponent = rsa_hex(RSA_E)
      seed = rsa_hex(RSA_SEED)

      # k - 2 * hLen - 2 = 190 bytes fit, one more does not.
      fitting = Age::RSA.oaep_encrypt(modulus, exponent, Bytes.new(190, 7_u8), RSA_LABEL, seed)
      assert_equal 256, fitting.size

      assert_raises_message(Age::Error, "message too long") do
        Age::RSA.oaep_encrypt(modulus, exponent, Bytes.new(191, 7_u8), RSA_LABEL, seed)
      end
    end

    it "raises for a zero modulus and a zero exponent" do
      assert_raises_message(Age::Error, "modulus is zero") do
        Age::RSA.oaep_encrypt(Bytes.new(256), rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))
      end
      assert_raises_message(Age::Error, "exponent is zero") do
        Age::RSA.oaep_encrypt(rsa_hex(RSA_N), Bytes.new(3), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))
      end
    end

    it "raises for a modulus outside the supported range" do
      message = rsa_hex(RSA_MSG)
      seed = rsa_hex(RSA_SEED)

      assert_raises_message(Age::Error, "too small") do
        Age::RSA.oaep_encrypt(Bytes.new(63, 0xFF_u8), rsa_hex(RSA_E), message, RSA_LABEL, seed)
      end
      assert_raises_message(Age::Error, "too large") do
        Age::RSA.oaep_encrypt(Bytes.new(1025, 0xFF_u8), rsa_hex(RSA_E), message, RSA_LABEL, seed)
      end
    end

    it "raises for a modulus whose top limb is empty" do
      modulus = rsa_hex(RSA_N)
      padded = Bytes.new(modulus.size + 4)
      modulus.copy_to(padded + 4)

      assert_raises_message(Age::Error, "zero top limb") do
        Age::RSA.oaep_encrypt(padded, rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))
      end
    end

    it "raises for an even modulus" do
      modulus = rsa_hex(RSA_N).dup
      modulus[255] = modulus[255] & 0xFE_u8

      assert_raises_message(Age::Error, "must be odd") do
        Age::RSA.oaep_encrypt(modulus, rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, rsa_hex(RSA_SEED))
      end
    end

    it "raises for a seed that is not 32 bytes" do
      assert_raises(ArgumentError) do
        Age::RSA.oaep_encrypt(rsa_hex(RSA_N), rsa_hex(RSA_E), rsa_hex(RSA_MSG), RSA_LABEL, Bytes.new(31))
      end
    end
  end

  describe ".oaep_decrypt" do
    it "recovers the message from the pinned 768-bit ciphertext" do
      message = Age::RSA.oaep_decrypt(
        rsa_hex(RSA_N_768), rsa_hex(RSA_D_768), rsa_hex(RSA_CIPHER_768), RSA_LABEL)

      assert_equal RSA_MSG, message.hexstring
    end

    it "inverts the OAEP encoding for the longest, shortest and empty messages" do
      modulus = rsa_hex(RSA_N_768)
      exponent = rsa_hex(RSA_E)
      private_exponent = rsa_hex(RSA_D_768)
      seed = rsa_hex(RSA_SEED)

      # 96 - 2 * 32 - 2 = 30 bytes fit in the 96-byte modulus.
      {RSA_MSG, "ff" * 30, ""}.each do |hex|
        message = hex.empty? ? Bytes.empty : rsa_hex(hex)
        encrypted = Age::RSA.oaep_encrypt(modulus, exponent, message, RSA_LABEL, seed)
        assert_equal message.hexstring,
          Age::RSA.oaep_decrypt(modulus, private_exponent, encrypted, RSA_LABEL).hexstring
      end
    end

    it "returns exactly the message, not the padded block" do
      # An exponent of 1 makes the decode read the OAEP block itself, so the
      # result length proves the padding was stripped.
      message = "sixteen byte key".to_slice
      block = Age::RSA.oaep_encrypt(
        rsa_hex(RSA_N_768), Bytes[1_u8], message, RSA_LABEL, Bytes.new(32, 9_u8))

      recovered = Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), Bytes[1_u8], block, RSA_LABEL)
      assert_equal message.size, recovered.size
      assert_equal message.hexstring, recovered.hexstring
    end

    it "rejects a ciphertext that is not the modulus length" do
      assert_raises_message(Age::Error, "ciphertext length") do
        Age::RSA.oaep_decrypt(
          rsa_hex(RSA_N_768), rsa_hex(RSA_D_768), rsa_hex(RSA_CIPHER_768)[0, 95], RSA_LABEL)
      end
    end

    it "rejects a ciphertext at or above the modulus" do
      assert_raises_message(Age::Error, "out of range") do
        Age::RSA.oaep_decrypt(
          rsa_hex(RSA_N_768), rsa_hex(RSA_D_768), Bytes.new(96, 0xFF_u8), RSA_LABEL)
      end
    end

    it "rejects a decrypted block whose leading byte is not zero" do
      block = Bytes.new(96)
      block[0] = 1_u8

      assert_raises_message(Age::Error, "RSA OAEP decryption error") do
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), Bytes[1_u8], block, RSA_LABEL)
      end
    end

    it "rejects a label that differs from the one used to encrypt" do
      assert_raises_message(Age::Error, "RSA OAEP decryption error") do
        Age::RSA.oaep_decrypt(
          rsa_hex(RSA_N_768), rsa_hex(RSA_D_768), rsa_hex(RSA_CIPHER_768), "wrong label")
      end
    end

    it "rejects a block with no 0x01 separator" do
      # A correct label hash, then a non-zero byte where the padding bytes
      # should be: there is no separator for the decoder to find.
      db = Bytes.new(96 - 33)
      Age::SHA256.digest(RSA_LABEL.to_slice).copy_to(db)
      message = "0123456789abcdef".to_slice
      message.copy_to(db + (db.size - message.size))

      assert_raises_message(Age::Error, "RSA OAEP decryption error") do
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), Bytes[1_u8], rsa_oaep_block(db), RSA_LABEL)
      end
    end

    it "rejects a non-zero padding byte before the 0x01 separator" do
      # PS must be all zero: a 0x01 that follows a stray non-zero byte is not
      # a valid separator, even though a separator byte is present.
      db = Bytes.new(96 - 33)
      Age::SHA256.digest(RSA_LABEL.to_slice).copy_to(db)
      db[40] = 0x30_u8
      db[41] = 1_u8
      "message".to_slice.copy_to(db + 42)

      assert_raises_message(Age::Error, "RSA OAEP decryption error") do
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), Bytes[1_u8], rsa_oaep_block(db), RSA_LABEL)
      end
    end

    it "accepts a well-formed hand-built block" do
      db = Bytes.new(96 - 33)
      Age::SHA256.digest(RSA_LABEL.to_slice).copy_to(db)
      db[41] = 1_u8
      "message".to_slice.copy_to(db + 42)
      plain = Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), Bytes[1_u8], rsa_oaep_block(db), RSA_LABEL)
      assert_equal "message".to_slice, plain[0, 7]
    end

    it "accepts a private exponent with redundant leading zero bytes" do
      d = rsa_hex(RSA_D_768)
      [1, 3, 17].each do |zeros|
        message = Age::RSA.oaep_decrypt(
          rsa_hex(RSA_N_768), rsa_zero_prefixed(d, zeros), rsa_hex(RSA_CIPHER_768), RSA_LABEL)
        assert_equal RSA_MSG, message.hexstring
      end
    end

    it "accepts a private exponent padded to the fixed modulus-width limb size" do
      # The 528-bit top-clear modulus has a 68-byte limb width while its
      # minimal private exponent is 66 bytes, so two leading zero bytes fit
      # inside the fixed-width representation.
      d = rsa_zero_prefixed(rsa_hex(RSA_D_TOP_CLEAR), 2)
      message = Age::RSA.oaep_decrypt(
        rsa_hex(RSA_N_TOP_CLEAR), d, rsa_hex(RSA_CIPHER_TOP_CLEAR), RSA_LABEL)
      assert_equal 0, message.size
    end

    it "rejects a private exponent wider than the modulus width" do
      d = rsa_hex(RSA_D_768)
      wide = Bytes.new(d.size + 1)
      wide[0] = 1_u8
      d.copy_to(wide + 1)

      assert_raises_message(Age::Error, "larger than its modulus") do
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), wide, rsa_hex(RSA_CIPHER_768), RSA_LABEL)
      end
    end

    it "rejects a zero private exponent and an unusable modulus" do
      assert_raises_message(Age::Error, "private exponent is zero") do
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_768), Bytes.new(3), rsa_hex(RSA_CIPHER_768), RSA_LABEL)
      end

      assert_raises_message(Age::Error, "too small") do
        Age::RSA.oaep_decrypt(Bytes.new(63, 0xFF_u8), rsa_hex(RSA_D_768), Bytes.new(63, 1_u8), RSA_LABEL)
      end

      even = rsa_hex(RSA_N_768).dup
      even[95] = even[95] & 0xFE_u8
      assert_raises_message(Age::Error, "must be odd") do
        Age::RSA.oaep_decrypt(even, rsa_hex(RSA_D_768), rsa_hex(RSA_CIPHER_768), RSA_LABEL)
      end

      padded = Bytes.new(rsa_hex(RSA_N_768).size + 4)
      rsa_hex(RSA_N_768).copy_to(padded + 4)
      assert_raises_message(Age::Error, "zero top limb") do
        Age::RSA.oaep_decrypt(padded, rsa_hex(RSA_D_768), rsa_hex(RSA_CIPHER_768), RSA_LABEL)
      end
    end
  end

  describe "a modulus with the top bit clear" do
    it "encrypts to the pinned ciphertext" do
      ciphertext = Age::RSA.oaep_encrypt(
        rsa_hex(RSA_N_TOP_CLEAR), rsa_hex(RSA_E), Bytes.empty, RSA_LABEL, rsa_hex(RSA_SEED))

      assert_equal 66, ciphertext.size
      assert_equal RSA_CIPHER_TOP_CLEAR, ciphertext.hexstring
    end

    it "decrypts a ciphertext made with that modulus" do
      plaintext = Age::RSA.oaep_decrypt(
        rsa_hex(RSA_N_TOP_CLEAR), rsa_hex(RSA_D_TOP_CLEAR),
        rsa_hex(RSA_CIPHER_TOP_CLEAR), RSA_LABEL)

      assert_equal 0, plaintext.size
    end
  end

  describe "the constant-time secret exponent" do
    it "decrypts reference ciphertexts for several key sizes" do
      assert_equal RSA_MSG,
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_1024), rsa_hex(RSA_D_1024), rsa_hex(RSA_C_1024), RSA_LABEL).hexstring
      assert_equal RSA_MSG,
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_2048B), rsa_hex(RSA_D_2048B), rsa_hex(RSA_C_2048B), RSA_LABEL).hexstring
    end

    it "matches the plain exponentiation when the CRT parameters are used" do
      crt1024 = Age::RSA::CrtParameters.new(
        rsa_hex(RSA_P_1024), rsa_hex(RSA_Q_1024), rsa_hex(RSA_IQMP_1024))
      crt2048 = Age::RSA::CrtParameters.new(
        rsa_hex(RSA_P_2048B), rsa_hex(RSA_Q_2048B), rsa_hex(RSA_IQMP_2048B))

      assert_equal RSA_MSG,
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_1024), rsa_hex(RSA_D_1024), rsa_hex(RSA_C_1024), RSA_LABEL, crt1024).hexstring
      assert_equal RSA_MSG,
        Age::RSA.oaep_decrypt(rsa_hex(RSA_N_2048B), rsa_hex(RSA_D_2048B), rsa_hex(RSA_C_2048B), RSA_LABEL, crt2048).hexstring
    end

    it "accepts CRT parameters with redundant leading zero bytes" do
      crt = Age::RSA::CrtParameters.new(
        rsa_zero_prefixed(rsa_hex(RSA_P_1024), 5),
        rsa_zero_prefixed(rsa_hex(RSA_Q_1024), 1),
        rsa_zero_prefixed(rsa_hex(RSA_IQMP_1024), 3))
      plaintext = Age::RSA.oaep_decrypt(
        rsa_hex(RSA_N_1024), rsa_hex(RSA_D_1024), rsa_hex(RSA_C_1024), RSA_LABEL, crt)
      assert_equal RSA_MSG, plaintext.hexstring
    end

    it "falls back to the plain exponentiation when the CRT set is inconsistent" do
      iqmp = rsa_hex(RSA_IQMP_1024)
      iqmp[iqmp.size - 1] ^= 0x01_u8
      even_prime = Age::RSA::CrtParameters.new(
        Bytes[2_u8, 0_u8, 0_u8, 0_u8, 0_u8], rsa_hex(RSA_Q_1024), rsa_hex(RSA_IQMP_1024))
      swapped_primes = Age::RSA::CrtParameters.new(
        rsa_hex(RSA_Q_1024), rsa_hex(RSA_P_1024), rsa_hex(RSA_IQMP_1024))
      iqmp_too_large = Age::RSA::CrtParameters.new(
        rsa_hex(RSA_P_1024), rsa_hex(RSA_Q_1024), rsa_hex(RSA_N_1024))
      wrong_iqmp = Age::RSA::CrtParameters.new(
        rsa_hex(RSA_P_1024), rsa_hex(RSA_Q_1024), iqmp)

      [even_prime, swapped_primes, iqmp_too_large, wrong_iqmp].each do |crt|
        plaintext = Age::RSA.oaep_decrypt(
          rsa_hex(RSA_N_1024), rsa_hex(RSA_D_1024), rsa_hex(RSA_C_1024), RSA_LABEL, crt)
        assert_equal RSA_MSG, plaintext.hexstring
      end
    end
  end

  describe ".bit_length" do
    it "measures the minimal big-endian encoding" do
      assert_equal 2048, Age::RSA.bit_length(rsa_hex(RSA_N))
      assert_equal 512, Age::RSA.bit_length(rsa_hex(RSA_N_512))
      assert_equal 528, Age::RSA.bit_length(rsa_hex(RSA_N_528))
      assert_equal 17, Age::RSA.bit_length(rsa_hex(RSA_E))
      assert_equal 1, Age::RSA.bit_length(Bytes[0_u8, 1_u8])
      assert_equal 0, Age::RSA.bit_length(Bytes.empty)
    end
  end
end
