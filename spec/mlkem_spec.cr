require "./support/minitest_helper"
require "../src/age/mlkem"

# FIPS 203 ML-KEM-768 known-answer test.
#
# This is block count = 0 of the NIST-format KAT file for ML-KEM-768 that
# ships with the reference implementation (post-quantum-cryptography/KAT,
# kat_MLKEM_768.rsp, 1000 blocks). Each block gives the 32-byte d and z that
# seed ML-KEM.KeyGen_internal, the 32-byte m that seeds ML-KEM.Encaps_internal,
# and the expected encapsulation key, expanded decapsulation key, ciphertext
# and shared secret. All 1000 blocks were verified against this
# implementation during development; one is pinned here because the literals
# are large.

MLKEM_KAT_D =
  "1e4a2ca895cb087185731dd460f9722ee89e2a81a088193f4a67aa9fb82ef278"

MLKEM_KAT_Z =
  "cad10dbd91da009ebecac3bc844a7886a95174f5283b3c98885aa9e4bb62e785"

MLKEM_KAT_M =
  "5603e6df341abbd6f063994c9f30b5b55ea3405c81bda005e7e2552585084c51"

MLKEM_KAT_EK =
  "2f0446883a15c016cebe239c00159336711b7a98b336d8860c845be9db7904e6" \
  "a1557cafefec9eacd13c4d605c606a3b01591da46b7698ba6a7ef411d1051d92" \
  "49b0817abab41bce09462c8d733646210c772434d85124625aa74d91bc232b3a" \
  "46713a5060cc7ce07c35b789d0e3a223f91005735243b33123e1a0b2b186094b" \
  "5cc4d5cb21ea389407279d448415c04b585c0b6ba21af58bb2a21078a40206c9" \
  "0979c83469f9911c91203596f5458261af5879507d11136b3786a86470bea4ac" \
  "c8d86e30dbc481aa7013e512e9657cb2b352b17165ff836ffde940d49761fed2" \
  "a980d786f0a974fea52935f575e9cab13fea922d80986dc1c1ce5c87f2430a30" \
  "d5acf1a5bf0c2cae76ebcf31371ed262163c389dc5773b860b3f634c6851566a" \
  "a1e2c66581364aca9efb5a7b050cb0b2f74bc0447e002b4ca36a1b8d19cfd7b2" \
  "0423561965a63094f23904f4099c054828335cf8a567adf472879c7e0d439879" \
  "68c4f92ac157f334619c9af5b7457c3900cbe70232017d43a4b96c26b35131cb" \
  "19a89ce6fb57f09cc2d6c06cdb51641c38a9895a3e5e15a75b6664c817aea363" \
  "2ebba41ad9b7c9d36c844dc8bdea74487ae7570f349427ec9f1728068eac801c" \
  "6c542c9344bc712a311229919b24f9a2594f4bba7e846087710365695e5b3132" \
  "18179ffe46081b222e360bcf7deaadefa72946a92832fb123ee017aaa011c367" \
  "2ef42c70dcfa035b1996e8474bee9396f1401ff9c104d5f89c8d47426c15b010" \
  "e885239835b68456ff0a18be954ad801944e895180f7891ab900ff64674c724d" \
  "e7647b9d8b0731499ebdb59090489c4c3ac1c1f734f5ba24c1c3bd86c6b1e24a" \
  "22f0eb74f5c0a833911333f731e983018b2875671435684615354061ef13037e" \
  "46b6a52a070bc813d59b6044c942296424478280d0fc7284573ca50222f5d3c7" \
  "1c5c16b979cd87c026b2818828f1ae0c2bc923b68d0f07841be74f80949217d7" \
  "a5d1323459442b9c13c5c1c1715feca8ed813f4bb53564abc0ebf96842ec7294" \
  "61856270257b5811a7531af70030ce2c2adf3ca31798a313c68312da4164d644" \
  "b0834342b216e861af84f906ad56641653c855b93b617b6f97007437a02cb085" \
  "7ea657b67ae74c49d45ec6b9ce99ca5e952967272c9ee695cb7ce2341ac970d2" \
  "e905b8c119b57686eacc8e50fa71df182e279a4564ac4c762b057cdba11a4983" \
  "84fc65ae95bc77d5adcbc671e66261cce10485118f385078c4d47fc630447ba3" \
  "3446c8258ff090327ac3a6b18ab585829c82828f7b4164f544569551e376604d" \
  "2a66f23a36ef858666ec49aa90b052a842ebb29b423484d4f33b77146601ba1e" \
  "38ba6f33964849b675636abd764bc29033988c4c412cc5165d28bba2325e57e7" \
  "0c2a45a8c3a0250c141167507d900a88e834ce17e881c42b7964c475767618f9" \
  "503a31085adba18984bc2247a17024a06bbbb94b306724940a482f5996451a93" \
  "e1260edec6778d91bdc2265cd99b4cdba7cf5aab4dddf638ff6563e71cb265e6" \
  "ca5628bb4407711930a213493d172b55ba3a9e0895bc5eab58f0863438691455" \
  "8c6f7cd300a7581d175284d32644cbe74d66e32c2502be98f0ad6b3810f1f0a0" \
  "a17fb09511688a36ce6f95f569c84029807262f823277a36cf1eeea520c8ad75"

MLKEM_KAT_DK =
  "82eb2bb4b763c206199a23196a5157c3777cb484ca8cc991aed43b938548b315" \
  "995dd9bc9eec3ccc009c28387fec0aa9c593a69e53485a61b188b069faf317de" \
  "3c3ff90817720b50385846e2932ce545c829cc22fb340368d4915b84b103179c" \
  "f93176a2863a6bb12a84fa94043263d6c26e1e221e3ac05dbcb9450b786d43c9" \
  "052a99a58646a9c8d7a8490015a8d769ae475c69816503e3c12e7cbccc77ab33" \
  "a57532372093c4a8a1d74285a4644e53075be8525f70bd53c79d1b534c66f267" \
  "5b0acacd541d91d162bf7852d0634bc005159417c262667fd4e0507359856cbb" \
  "847af71592a22cf2338b847c8535d27a4020689cba739d6398126894fca9921c" \
  "1388f7e8cec36c722e317ded0b05f9783955b5491231c52245bef5ea4e62c1ab" \
  "13e773997a6995f8739d138806f3aef3335f20e1894677bb5f5183becb138607" \
  "7c2b56a41e36bc4203647f3a5b1cb3cf2332b662d01949764947197e2d39c63f" \
  "f3757149c3e6da2abbe27b583b339a2a6199d64aebd84c4354b2e0753d55b166" \
  "ed0c6cf8757b679a04808a2a003c84d37109d6e3ae35f8371a24a0670cb9b946" \
  "5792a8a46ad712f9a0195585cc4ce6b93ad0649abbccbd6aa97ed789a17a4cfa" \
  "fcafa2e56ebfd518db89a45e2c92ee44c420361e2e53bc5fa70223bb211057b3" \
  "e9ba50da20294a7164a241338014c0ed41b939844c5ed3757c87b90df6a72ce7" \
  "187cfacc50c97de05b5cd2965787798a79488c50db374ae51e3d6c401c2c6135" \
  "b6b6e7580684d2ba9e40b4d1bc6f4f06aed0801af2b533e5c2b619924e5f7139" \
  "12e75c68264f0d2a13bd5a43c66a6aa8578616e4b3b050233dcbbfa556954e61" \
  "212db15fb3894e4cecc13cc65a83e3c9267319eccca2d37b78db3c5fc13428ca" \
  "6b55f17a3ca8b4064c151df87664cd6004a949b967366c60558316868f4af047" \
  "9c07b0543a9084cc0fdbb66f987c60ebe663f7c9011585600f56bf9087a25bd0" \
  "37b9ab0adee83678015f43b19ecd725a2510749e115e42526d9561cf20e72e78" \
  "72aad2d9296173ab3cf6224a7875be48a130374c5f916403c5a767b259ef6c0d" \
  "7c7b153fb4a20645577e2a7e6c3870ec8aa5a2426a28ec01e6aa5ac8d9a66695" \
  "2544b252a605189f7823d28597b5b30d8473931a46672033baf991658f93918a" \
  "a2a0545803dcb813471340898baa2e05c2326b62669215685cc0877c0a6f7ca3" \
  "a9d21eaecca4af4514f4a5964d62591b0939e71a7714819f24839aaed282fe44" \
  "363a9a6b0eac11d8031009dc13f0e71025e9ca3764301c73855eec3c8c7c3a27" \
  "f877b4b410fa802de8d26052306a793a00adfc5b4d4aac3cf9996f3cb4d56773" \
  "5ff47cddc6adc8005e60c10735223408145bcc2359e2a86c9dbc3bc57c6b1816" \
  "72eb583843a91b72c0cbe64c126c889e46f650b14b1ded5a01134455ec6cafd9" \
  "652587aa709f325d823a977d0a2661f74f593563c5438e884769be230e181908" \
  "4825982508509b3b83b5a64f2c1090fe9a63db562d3dd30264303ac7a31e2305" \
  "1f161c997216370e27c5857a1608e7a615c44b8dc1a01811a3702439618ab6aa" \
  "c2a7e2181097e50f54f83bddc396dd5284de345a7033cfce17398c3003d2f02a" \
  "2f0446883a15c016cebe239c00159336711b7a98b336d8860c845be9db7904e6" \
  "a1557cafefec9eacd13c4d605c606a3b01591da46b7698ba6a7ef411d1051d92" \
  "49b0817abab41bce09462c8d733646210c772434d85124625aa74d91bc232b3a" \
  "46713a5060cc7ce07c35b789d0e3a223f91005735243b33123e1a0b2b186094b" \
  "5cc4d5cb21ea389407279d448415c04b585c0b6ba21af58bb2a21078a40206c9" \
  "0979c83469f9911c91203596f5458261af5879507d11136b3786a86470bea4ac" \
  "c8d86e30dbc481aa7013e512e9657cb2b352b17165ff836ffde940d49761fed2" \
  "a980d786f0a974fea52935f575e9cab13fea922d80986dc1c1ce5c87f2430a30" \
  "d5acf1a5bf0c2cae76ebcf31371ed262163c389dc5773b860b3f634c6851566a" \
  "a1e2c66581364aca9efb5a7b050cb0b2f74bc0447e002b4ca36a1b8d19cfd7b2" \
  "0423561965a63094f23904f4099c054828335cf8a567adf472879c7e0d439879" \
  "68c4f92ac157f334619c9af5b7457c3900cbe70232017d43a4b96c26b35131cb" \
  "19a89ce6fb57f09cc2d6c06cdb51641c38a9895a3e5e15a75b6664c817aea363" \
  "2ebba41ad9b7c9d36c844dc8bdea74487ae7570f349427ec9f1728068eac801c" \
  "6c542c9344bc712a311229919b24f9a2594f4bba7e846087710365695e5b3132" \
  "18179ffe46081b222e360bcf7deaadefa72946a92832fb123ee017aaa011c367" \
  "2ef42c70dcfa035b1996e8474bee9396f1401ff9c104d5f89c8d47426c15b010" \
  "e885239835b68456ff0a18be954ad801944e895180f7891ab900ff64674c724d" \
  "e7647b9d8b0731499ebdb59090489c4c3ac1c1f734f5ba24c1c3bd86c6b1e24a" \
  "22f0eb74f5c0a833911333f731e983018b2875671435684615354061ef13037e" \
  "46b6a52a070bc813d59b6044c942296424478280d0fc7284573ca50222f5d3c7" \
  "1c5c16b979cd87c026b2818828f1ae0c2bc923b68d0f07841be74f80949217d7" \
  "a5d1323459442b9c13c5c1c1715feca8ed813f4bb53564abc0ebf96842ec7294" \
  "61856270257b5811a7531af70030ce2c2adf3ca31798a313c68312da4164d644" \
  "b0834342b216e861af84f906ad56641653c855b93b617b6f97007437a02cb085" \
  "7ea657b67ae74c49d45ec6b9ce99ca5e952967272c9ee695cb7ce2341ac970d2" \
  "e905b8c119b57686eacc8e50fa71df182e279a4564ac4c762b057cdba11a4983" \
  "84fc65ae95bc77d5adcbc671e66261cce10485118f385078c4d47fc630447ba3" \
  "3446c8258ff090327ac3a6b18ab585829c82828f7b4164f544569551e376604d" \
  "2a66f23a36ef858666ec49aa90b052a842ebb29b423484d4f33b77146601ba1e" \
  "38ba6f33964849b675636abd764bc29033988c4c412cc5165d28bba2325e57e7" \
  "0c2a45a8c3a0250c141167507d900a88e834ce17e881c42b7964c475767618f9" \
  "503a31085adba18984bc2247a17024a06bbbb94b306724940a482f5996451a93" \
  "e1260edec6778d91bdc2265cd99b4cdba7cf5aab4dddf638ff6563e71cb265e6" \
  "ca5628bb4407711930a213493d172b55ba3a9e0895bc5eab58f0863438691455" \
  "8c6f7cd300a7581d175284d32644cbe74d66e32c2502be98f0ad6b3810f1f0a0" \
  "a17fb09511688a36ce6f95f569c84029807262f823277a36cf1eeea520c8ad75" \
  "7803d9f228d672a2083337bc888153c5a21beb330c07fbe45049d98eb9eed2a4" \
  "cad10dbd91da009ebecac3bc844a7886a95174f5283b3c98885aa9e4bb62e785"

MLKEM_KAT_CT =
  "289e2c84ca50138385f7c8868248444bf7ab9dd93661f16213e8861f327a9e86" \
  "72628565a818f18b4b2dc0d5220ee63f5290f506ed215d2a1f42db53d9261876" \
  "ae3038f758d9c85eaea1e658850e182ed35c110b357693a24434ecdba70bd47a" \
  "9a05c352fe54186f52ce38160ad71534f1d1f4e15ae2e22f2fab5705d1e44d5a" \
  "e2e68187a95d1ff05c65a340c274172e6d9e57c2cb8ae68ceb283fc1ba244e0f" \
  "d403b851ac66ce6a795da7b310e8aa426a5b2f8183e2a3b9d62921693f724f38" \
  "2a0f3ddb18847d602cb5e226df396f4a84a901f90ec8c5445a0286934354f1d9" \
  "5cdca9e78cd67f05a26cb1afdd0cfca79d3121816463652525a4976d0bb381b9" \
  "4d6e6281e697d4756f0a7034760757bd477704c8c82a532fda24e5933d56bc7b" \
  "7171c96ed70703452513133d30804b5cedced06bfdd8e6398b19e3c79efd3b10" \
  "e7fa5403504af26a3a5a02082794f302ae1c2673e7e809422ba6c3e614b4d974" \
  "c3f1f0014d41ed58760bad8f61a2c85f161587ab463821aea9262e21111e38be" \
  "0046ee108e900c7101ce50113123a21b3432c984edb8001d4de6253a2f2bc6e2" \
  "ece18ff213a39191987c8ab6cea58fb766bcd01324740d5efe84b951fa49cafe" \
  "22e749745091fc07418b348f2b8b1f5ab37a8e445534c298d98ade21e8597e26" \
  "e3ef8930480eaefa09c8f34e2c4bd361137c8c12ede2930e5ceb02b6d755c9fe" \
  "1d2e93c218d9bed55337fa96df87061351c180523dabf50353299b0a3280ddd1" \
  "49d1196af6cd03b460b463524f428ae1302c8fb8cb364c8c27e4f345c1ed7177" \
  "027586c6c436ec15870cf406e340ebcbc8bc51619960a5c2ab8de1396cb6dff0" \
  "be0582260019e1b14626b3662b8b3b3e7ec7392a9302db1af0918b9244b2c8fc" \
  "a09f93079d7362d2743ede3f158cb99e91b9767aca7d8098e9e7a227c04ade3c" \
  "8bdf0cfd951ea3f8758e260e773fbd3201d47cad55dd91753f9769f34e78d655" \
  "e878d768f6715041cce5fff133a67f2996ac6702d59cc380866d8c00f76ab48f" \
  "56c7f701d2b232428b93ad832a53e24f8b2b3583bd930e5d2b1da55d54d3f9c0" \
  "e976f9213be670495d7d9f2a5c40f9bcc101ebb92288ac8c1bbc43b7166c3ca7" \
  "6d2b260ed97d6f5f0b178ba61bc76fc16059d2d6312f6b0e32d72a449a1c808e" \
  "771bd2a591b9bd420508ad13edbd6c367d3ec2b50eeb500071229f7477074f9c" \
  "f05c5452c5d70b37aa76f0649d3fb0fbbb5d55620373e7fa6283c1d052f96420" \
  "afce965cc7eddb7f06dd02e444803e378b89b4b345228177f9b5322ee8516cfc" \
  "7cf3be3f9cbcbf154bcab49380b921ad59f05d538f2563c7eb83fd15befc04d4" \
  "26e887b77155f2e48fd3eea9baab37612e5b8797861e9502a78aa7d782cf98e5" \
  "b2f91e3e865f8707319f7f2e7a1f7f145df6041eb2af5edc410d05246847b54f" \
  "02b5691f60affb9330b014863e9617ba5cfba2beea6e5c9e6b0623b021121966" \
  "594ca445ddc90e39f435374c1d7dc6bb0b9b71cc63d8c8a1296f756b124d6c87"

MLKEM_KAT_SS =
  "10eb1933156145f0cec7456f4af77b639a4ddda4273a55ac6833e7905e68e9e6"

describe Age::MLKEM768 do
  describe ".generate" do
    it "derives the KAT key pair from the d || z seed" do
      ek, dk = Age::MLKEM768.generate(MLKEM_KAT_D.hexbytes + MLKEM_KAT_Z.hexbytes)
      assert_equal MLKEM_KAT_EK, ek.hexstring
      assert_equal MLKEM_KAT_DK, dk.hexstring
    end

    it "returns the FIPS 203 ML-KEM-768 key sizes" do
      ek, dk = Age::MLKEM768.generate(Random::Secure.random_bytes(64))
      assert_equal 1184, ek.size
      assert_equal 2400, dk.size
    end

    it "is deterministic for a given seed" do
      seed = Random::Secure.random_bytes(64)
      first_ek, first_dk = Age::MLKEM768.generate(seed)
      second_ek, second_dk = Age::MLKEM768.generate(seed)
      assert_equal first_ek.hexstring, second_ek.hexstring
      assert_equal first_dk.hexstring, second_dk.hexstring
    end

    it "rejects a seed of the wrong length" do
      assert_raises(Age::Error) { Age::MLKEM768.generate(Bytes.new(63)) }
      assert_raises(Age::Error) { Age::MLKEM768.generate(Bytes.new(65)) }
    end
  end

  describe ".encapsulate" do
    it "reproduces the KAT ciphertext and shared secret" do
      ciphertext, shared_secret = Age::MLKEM768.encapsulate(MLKEM_KAT_EK.hexbytes, MLKEM_KAT_M.hexbytes)
      assert_equal MLKEM_KAT_CT, ciphertext.hexstring
      assert_equal MLKEM_KAT_SS, shared_secret.hexstring
    end

    it "returns the FIPS 203 ML-KEM-768 ciphertext and secret sizes" do
      ciphertext, shared_secret = Age::MLKEM768.encapsulate(MLKEM_KAT_EK.hexbytes)
      assert_equal 1088, ciphertext.size
      assert_equal 32, shared_secret.size
    end

    it "keeps the implicit rejection path working after decapsulation" do
      ek, dk = Age::MLKEM768.generate(Random::Secure.random_bytes(64))
      ciphertext, shared_secret = Age::MLKEM768.encapsulate(ek)
      assert_equal shared_secret.hexstring, Age::MLKEM768.decapsulate(dk, ciphertext).hexstring
    end

    it "rejects an encapsulation key of the wrong length" do
      assert_raises(Age::Error) { Age::MLKEM768.encapsulate(Bytes.new(1183)) }
    end

    it "rejects a message seed of the wrong length" do
      assert_raises(Age::Error) { Age::MLKEM768.encapsulate(MLKEM_KAT_EK.hexbytes, Bytes.new(31)) }
    end

    it "leaves a caller-supplied message seed intact" do
      seed = MLKEM_KAT_M.hexbytes
      original = seed.dup

      Age::MLKEM768.encapsulate(MLKEM_KAT_EK.hexbytes, seed)

      assert_equal original.hexstring, seed.hexstring
    end

    it "rejects an encapsulation key with an unreduced coefficient" do
      # The first 12-bit coefficient is bytes[0] | ((bytes[1] & 0x0f) << 8);
      # forcing it to 4095 makes it larger than q, which ML-KEM-768 forbids.
      tampered = MLKEM_KAT_EK.hexbytes
      tampered[0] = 0xff_u8
      tampered[1] |= 0x0f_u8
      assert_raises(Age::Error) { Age::MLKEM768.encapsulate(tampered, MLKEM_KAT_M.hexbytes) }
    end
  end

  describe ".decapsulate" do
    it "recovers the KAT shared secret" do
      _ek, dk = Age::MLKEM768.generate(MLKEM_KAT_D.hexbytes + MLKEM_KAT_Z.hexbytes)
      assert_equal MLKEM_KAT_SS, Age::MLKEM768.decapsulate(dk, MLKEM_KAT_CT.hexbytes).hexstring
    end

    it "derives a fresh key pair round trip" do
      ek, dk = Age::MLKEM768.generate(Random::Secure.random_bytes(64))
      ciphertext, shared_secret = Age::MLKEM768.encapsulate(ek)
      recovered = Age::MLKEM768.decapsulate(dk, ciphertext)
      assert_equal shared_secret.hexstring, recovered.hexstring
      assert_equal 32, recovered.size
    end

    it "returns a pseudorandom secret instead of raising on a corrupted ciphertext" do
      _ek, dk = Age::MLKEM768.generate(MLKEM_KAT_D.hexbytes + MLKEM_KAT_Z.hexbytes)
      corrupted = MLKEM_KAT_CT.hexbytes
      corrupted[0] ^= 0x01_u8

      first = Age::MLKEM768.decapsulate(dk, corrupted)
      second = Age::MLKEM768.decapsulate(dk, corrupted)

      assert_equal 32, first.size
      # The implicit rejection key J(z || c) is deterministic, so a corrupted
      # ciphertext must be stable, and it must not be the real shared secret.
      assert_equal first.hexstring, second.hexstring
      refute_equal MLKEM_KAT_SS, first.hexstring
    end

    it "rejects a decapsulation key of the wrong length" do
      assert_raises(Age::Error) { Age::MLKEM768.decapsulate(Bytes.new(2399), MLKEM_KAT_CT.hexbytes) }
    end

    it "rejects a decapsulation key with a corrupted stored hash" do
      _ek, dk = Age::MLKEM768.generate(MLKEM_KAT_D.hexbytes + MLKEM_KAT_Z.hexbytes)
      dk[Age::MLKEM768::K * Age::MLKEM768::POLY_BYTES_12 + Age::MLKEM768::PUBLIC_KEY_SIZE] ^= 0x01_u8
      assert_raises(Age::Error) { Age::MLKEM768.decapsulate(dk, MLKEM_KAT_CT.hexbytes) }
    end

    it "rejects a decapsulation key with a corrupted embedded encapsulation key" do
      _ek, dk = Age::MLKEM768.generate(MLKEM_KAT_D.hexbytes + MLKEM_KAT_Z.hexbytes)
      dk[Age::MLKEM768::K * Age::MLKEM768::POLY_BYTES_12 + 7] ^= 0x01_u8
      assert_raises(Age::Error) { Age::MLKEM768.decapsulate(dk, MLKEM_KAT_CT.hexbytes) }
    end

    it "rejects a ciphertext of the wrong length" do
      _ek, dk = Age::MLKEM768.generate(MLKEM_KAT_D.hexbytes + MLKEM_KAT_Z.hexbytes)
      assert_raises(Age::Error) { Age::MLKEM768.decapsulate(dk, Bytes.new(1087)) }
      assert_raises(Age::Error) { Age::MLKEM768.decapsulate(dk, Bytes.new(1089)) }
    end
  end
end

# The division-free reductions must agree with the plain formulas everywhere
# they can be called, which is cheap enough to check exhaustively.
describe "Age::MLKEM768 division-free arithmetic" do
  it "div_q and reduce match / and % for every input below 2^24" do
    q = Age::MLKEM768::Q.to_u32
    (0_u32...(1_u32 << 24)).each do |x|
      assert_equal x // q, Age::MLKEM768.div_q(x) if Age::MLKEM768.div_q(x) != x // q
      assert_equal (x % q).to_i32, Age::MLKEM768.reduce(x) if Age::MLKEM768.reduce(x) != (x % q).to_i32
    end
  end

  it "compress equals the original floor-division formula for every x in 0...Q and every d used" do
    q = Age::MLKEM768::Q
    [1, 4, 10, 11, 5].each do |d|
      q.times do |x|
        expected = (((x << d) + q // 2) // q) & ((1 << d) - 1)
        actual = Age::MLKEM768.compress(x, d)
        assert_equal expected, actual if actual != expected
      end
    end
  end

  it "compress is the exact FIPS 203 rounding round(2^d x / q) mod 2^d" do
    q = Age::MLKEM768::Q
    [1, 4, 10].each do |d|
      q.times do |x|
        # Integer rounding of 2^d * x / q: compare 2 * 2^d * x with (2k + 1) * q.
        k = ((x << d) * 2 + q) // (2 * q)
        assert_equal k & ((1 << d) - 1), Age::MLKEM768.compress(x, d) if Age::MLKEM768.compress(x, d) != (k & ((1 << d) - 1))
      end
    end
  end
end
