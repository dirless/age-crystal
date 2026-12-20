require "./support/minitest_helper"
require "../src/age/mlkem768p256tagv2"

# C2SP/C2SP#402 (still an open spec PR; age v1.4.0 implements it), "mlkem768p256tagv2 recipient
# stanza": the published example recipient, encapsulated key and tag, also
# pinned by tag_test.go in age v1.4.0 (TestTagVectors).
MLKEM768P256TAGV2_VECTOR_RECIPIENT =
  "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vt" \
  "nmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhm" \
  "rltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh" \
  "7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2" \
  "lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sj" \
  "ztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5s" \
  "g59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a" \
  "6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73" \
  "eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84f" \
  "ylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7n" \
  "repdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy" \
  "693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95n" \
  "ahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8" \
  "t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv9" \
  "3xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0" \
  "umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmf" \
  "t5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwh" \
  "q3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j" \
  "3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93p" \
  "s60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9" \
  "pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfs" \
  "rs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5d" \
  "a4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdky" \
  "sy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5" \
  "v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz0" \
  "8kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja" \
  "3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpq" \
  "h9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7k" \
  "wnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtc" \
  "t2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewz" \
  "p766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46f" \
  "nyts4sthrxadfllha3avu49wsj2c4jx"
MLKEM768P256TAGV2_VECTOR_TAG = "RVVMmQ"
MLKEM768P256TAGV2_VECTOR_ENC =
  "T8P8TIsrzv33AhLYDRLkb81oaz/KM1exF3emno9CNRrH60TLj3sy8opqJyodBbLN" \
  "ajiKhqUDMFdcZmgFhL3Al+AmewknecoZPBoApOXw5dFX5EfdRsJ7PHJPU85hwJmm" \
  "mHeroEpHNJfntOohcYa/Ae1vOJ/8QMa2AapryzYsvvExZFba/sMJ6und3XRoVFuZ" \
  "pnKCBXR33N3cC8pGDc5FHvDk5v89fjbZxDmF3FAmd2yBqOu8bXlI7/EJRSax2osy" \
  "cNtR3uk+2Abs2+E9HtmWqa1X0rZL9UTvI4YYKITau41sN7fHJGUUfU5lgMPjD+Rh" \
  "Rp+Ux04JTBUcGB1Nw15SewY8OgrY8PGymBb/uQsbL8glvbZ9Mcbqw8tKnnC+NoBX" \
  "iRS6w4fe2YQvIyhbjRS8G63ZQtmsELldMvoXoWq11GOv4h/w1QYV+rTGEFF9CUjI" \
  "mw5dyndRUudR3w2MYXvZf1r61dpPrS0pFYm7jbTS80FIvquvRp7F4njHcYVywsmj" \
  "GEYabGqffHhj+WSIF+6VzwvA1K6ckpDeQ72XYln6kJOKDnv3VdMorUBGppC8Swkd" \
  "k+w76vsSjirKZyQDZIbcPweTbOBIu41H/sPApIIMW+vL+IuW3VoF6U9rxC8b9Rdm" \
  "9ITssUNxJMzfhSeIIK5IDSBgyCnllKmEiDSUp7ofNgufwtT0d5NQekPOfjSLzifz" \
  "MUs9knxDaLRHGVxklthIX9zpEXcKZbS3iojjTjSY6MSCqICr7H30lVojDQAoQ/Do" \
  "tCDcS82SCRzkXQNfSGYkfgt8aiU9ix5VFzo4sz1ixJAB/yLO08grgLgQEaa89C++" \
  "u2ScnN1HpUCmx3ovPNkOyMd92E3WRROPUQKtmlmwm+KHwAnYaCD3G4OlP6HTRdNY" \
  "A037hrRzkYIH+DKV5sqhbFf3ayVChOUVZ1Vjh5Amu+6uoLwr3uT01KYNAX0+iwz4" \
  "kS4VmVplFH+NbH5fRXdphRaZiGkCCHsZcUZAXzasQDvsVL7xm423ktD/nGbn7Ja9" \
  "nEf2GPRqy2Nj/I/tzKDaxqM8YRTtDY9/oQmNIn1tcHoO9yn0UMLkBDIoZZLSnnm3" \
  "MTKxKAftjW1zXIdkPeTSM7UYhG9Tnobe04dSO3Y+cC09QVslhQJkmysSsKOU3Skd" \
  "1ZhHV0Y4ETivjhm8YYYOhnHpYX0xWHsnVMkErNRLKjRCYd58p6rugnVApVOZ3KTc" \
  "5smj0JhXcvJujp/nBefyg4RVDD+Vcb63ukigo7RFvkiAWFPEn/cWaOWdIVdkLOhj" \
  "p6R84woF08jBSld7yGnuVJrdPQHcaDR/lKCE+jjRoMsHbRr7bohFZQOLgGD3uqbH" \
  "0V42TfkBBTafy2T9zMtLHkc6KwYyXILVZQ7hybEbGRiimA0O4wcyvlL3lOT4X7g7" \
  "/ODvqv5n6CVnuh/GFiEDZ40qp4sxOlkFJ4Q0ZpqItTkEv45v+pE22yEy8fSm9nFv" \
  "a6B5lpiSSbEB7QKfyyH7EbCwnmLTLk5X860JKat2Hb+PqrB3Yp+EqT7z46RHdm4Q" \
  "+Q"

# age v1.4.0 tag/internal/age-plugin-tagtest: the hybrid recipient
# filippo.io/hpke MLKEM768P256 DeriveKeyPair derives from the seed
# "age-plugin-tagtest". This pins the seed expansion (SHAKE256 into the ML-KEM
# seed then the P-256 scalar), ML-KEM key generation and the Bech32 encoding.
MLKEM768P256TAGV2_TAGTEST_RECIPIENT =
  "age1tagpq14h4z7cks9sxftfc8tq4xektt4854ur9rv76tvujdvtzk2fmyywkvh9z2emz3x4epvhz7qdt2v7uksyyq2cdzf3k04ny0g5sc3u4heqh3r9v4cnwhfjw0a2azpgmnk9xk02wvywt5szcq6q3jvwsjxvkn3tsk52vqjczdcvc398ym4j6cvqas4w99gkgt7ur3fmt4g873phr23tgxw3f7wgsz9zxz7m8cp27vpq3h5vc8nssjemtr2etmtmqkg4fzn2u9x9zvtysuya5yrytgx482ftx9864h8a6pprarxd3d0qe8nw2at5ekg3tsahtef7kawasxjamyckw2ans6v933vuypcfrra32f89r2v72mka9hhc55s49xe2khfsq7w9r2zynuzfx4fg6v7jjncsc87rw2yy8qp8hr27edus6zw5xd6m3hax2nxhl2dys9792z3wp5c034sfkrxe86guj7pfdh7sytzrufl9euhuhyf9w6c7z2nwf7v5v8f2s4gplgvfx4jj4le22k2qn242qkqkcwx7llfyrct7jm2wcv0ytypeh6h93ezgtd7q6zr428qze3dec5jxlc5xxjetyephp42fljft3s02p0570kjwyfeyjcnks2vglkvyus5g9l4z6m0gf8wu22ygfm40028txwjlxvvgnn7c36z783c6tmc9k5nef8nucj6u3ustff5vhtnzhnscsvsz79wzrkv3sujtntx4wezucy6lp49flmnyydn3khk2xsesw0ekn4u44nzqw2g2rjyrrl7crshlzttgpe0jvqycjzp9kmtz23t3yu0w9j4n344nnrf88k2jqqfpjxte38pcn0epr879pqsuvajxrkmsas89pvfrzwcewneujn08guj5pvvrtn5hzzg2y6u4wwjqqxx4x8w65yc4dchf750dft8kgcttt2f6j0j5v8s7tkaua78tte7artdfar544vl0rau79h95mc4ghp887z82s6rq93txpkvan86n963kagqkldngnkjcn28zdrh38vdxj002zqs9mx7zjvg3ynzdfhfakkynt9fyqpaxpsdrsqrycuhw5ykwgjz6wldef7xtu6p689234hstxe7v8e5422f2dy8ystn57z3fvy9yfrm4t3lye6ejk5n6x8zqexmql7lx965xcxuuy38xzyt8j9qprnwgfqgx54l4tnjdpzdde6xgmwtnpkfwvyr7rkgnavvjn6a3e56wtvjx3evmhjjxvukpq5zqrj0s4sntkz3yeszs5dty8q0q6m7dgp6mjpvaer0c4343g72eycfqzkjupeaemh0n8e935hqs8fh3jgk7fzyxctzuqlx6d2q9jaf8r9wu4sjxj5w6ppw7m9c3hxrzpcv2uek3kxnndgf2hd99q9v2ux8pjkv29ntslvnvhy09dvcy9578rt89gf4cj4cu79zjxtlj3dpct6rjme02zj3qspsade96njkkufu9zuq2lk3qwvddpxjkqm2hnpqwck54zug7ctvkgvk325lwkg4q5rf73zkgys5e9y8jqc96ntdyl4r78lgtw4k5uljk5ttf46s3gc0rq0jwmddnxt875twwq92505zh3zkse5ag2dhjjxyfzkn7xv3j0kv9r3jzpvgep8fq6z8mar509u4fvnhvthp2ah0r45lsyq0mm6fwkcs30v8k9wzvgt6uvcty6qsjvarjs3htym69zu43m4jd3k4tllrr8c05v6p6spuhup4hkk2p9fp9lxafe3pntcn4nk83gzhjjpcjwyg7jcyz5uancu0fakgz27up7ymzp2xv3sqyqewkkqynskw9qkvysrncxj0cy7dt6q8dsseuwmc2urfmcvkykf82wfa54t85hqx8gywhmhzunm2x0d66a4pwl0xl78fhkces5dpq8pfnp35m5a3u8vdam64zx5s5x9cmnrx3zr066f4f8hlecqnq2fd5quw79ljg3q5nvs6ggmm4gkc"

private def hybrid_tagtest_seed : Bytes
  # filippo.io/hpke SHAKE256 labeledDerive for MLKEM768-P256 (kem_id 0x0050):
  # SHAKE256(ikm || "HPKE-v1" || "KEM" || I2OSP(kem_id, 2) || I2OSP(len(label), 2)
  # || label || I2OSP(32, 2))
  context = Age::SHA3::SHAKE256::Context.new
  context.update("age-plugin-tagtest".to_slice)
  context.update("HPKE-v1".to_slice)
  context.update(Age::HPKE.kem_suite_id(Age::HPKE::MLKEM768P256Suite::KEM_ID))
  context.update(Bytes[0, 13])
  context.update("DeriveKeyPair".to_slice)
  context.update(Bytes[0, 32])
  context.squeeze(32)
end

private def hybrid_identity_string(seed : Bytes) : String
  Age::Bech32.encode(Age::MLKEM768P256TAGV2_IDENTITY_HRP, seed).upcase
end

private def mlkem768p256tag_keypair : {Age::MLKEM768P256TagV2Identity, Age::MLKEM768P256TagV2Recipient}
  identity = Age::MLKEM768P256TagV2Identity.new(hybrid_identity_string(Random::Secure.random_bytes(32)))
  {identity, Age::MLKEM768P256TagV2Recipient.new(identity.public_key)}
end

private def hybrid_stanza(type : String, info : String, tag_label : String, legacy_hash : Bool,
                          recipient : Age::MLKEM768P256TagV2Recipient, file_key : Bytes) : Age::Format::Stanza
  _, bytes = Age::Bech32.decode(recipient.public_key.value, nil)
  enc, body = Age::HPKE::MLKEM768P256Suite.seal(bytes, info.to_slice, Bytes.new(0), file_key)
  hash = legacy_hash ? Age::SHA256.digest(bytes[1184..])[0, 4] : Age::SHA256.digest(bytes)
  tag = Age::TagV2.tag(tag_label, enc, hash)
  Age::Format::Stanza.new(type, [Age::Format.b64_encode(tag), Age::Format.b64_encode(enc)], body)
end

private def mlkem768p256tag_cli : String?
  Process.find_executable("age")
end

private def mlkem768p256tag_cli_writes_v2?(recipient : String) : Bool
  cli = mlkem768p256tag_cli
  return false unless cli
  captured = IO::Memory.new
  status = Process.run(cli, args: ["-e", "-r", recipient],
    input: IO::Memory.new("x"), output: captured, error: Process::Redirect::Close)
  status.success? && String.new(captured.to_slice).includes?("\n-> mlkem768p256tagv2 ")
end

describe "mlkem768p256tagv2 published vectors" do
  it "computes the specification example tag over the whole recipient" do
    _, recipient = Age::Bech32.decode(MLKEM768P256TAGV2_VECTOR_RECIPIENT, nil)
    assert_equal 1249, recipient.size
    enc = Age::Format.b64_decode(MLKEM768P256TAGV2_VECTOR_ENC)
    assert_equal 1153, enc.size
    tag = Age::TagV2.tag(Age::MLKEM768P256TAGV2_INFO, enc, Age::SHA256.digest(recipient))
    assert_equal MLKEM768P256TAGV2_VECTOR_TAG, Age::Format.b64_encode(tag)
  end

  it "does not compute the example tag the legacy way" do
    _, recipient = Age::Bech32.decode(MLKEM768P256TAGV2_VECTOR_RECIPIENT, nil)
    enc = Age::Format.b64_decode(MLKEM768P256TAGV2_VECTOR_ENC)
    legacy = Age::TagV2.tag(Age::MLKEM768P256TAG_INFO, enc, Age::SHA256.digest(recipient[1184..])[0, 4])
    refute_equal MLKEM768P256TAGV2_VECTOR_TAG, Age::Format.b64_encode(legacy)
  end

  it "parses the specification example recipient" do
    recipient = Age::MLKEM768P256TagV2Recipient.new(MLKEM768P256TAGV2_VECTOR_RECIPIENT)
    assert recipient.postquantum?
  end

  it "derives the age-plugin-tagtest recipient from its seed" do
    identity = Age::MLKEM768P256TagV2Identity.new(hybrid_identity_string(hybrid_tagtest_seed))
    assert_equal MLKEM768P256TAGV2_TAGTEST_RECIPIENT, identity.public_key.value
  end
end

describe Age::MLKEM768P256TagV2Recipient do
  it "rejects a recipient with the wrong HRP or length" do
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Recipient.new(Age::Bech32.encode("age1pq", Random::Secure.random_bytes(1249))) }
    short = Age::Bech32.encode(Age::MLKEM768P256TAGV2_RECIPIENT_HRP, Random::Secure.random_bytes(1248))
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Recipient.new(short) }
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Recipient.new("") }
  end

  it "rejects an overlength recipient before decoding it" do
    assert_raises_message(Age::Error, "too long") do
      Age::MLKEM768P256TagV2Recipient.new("age1tagpq1" + "q" * 10_000)
    end
  end

  it "caps a wrong-HRP recipient error fragment" do
    wrong = Age::Bech32.encode("age1tagpq1" + "a" * 500, Bytes.empty)
    error = assert_raises_message(Age::Error, /Invalid recipient key HRP/) do
      Age::MLKEM768P256TagV2Recipient.new(wrong)
    end
    assert error.message.to_s.bytesize < 150
    assert error.message.to_s.includes?("...")
  end

  it "rejects a recipient whose P-256 half is not a curve point" do
    _identity, recipient = mlkem768p256tag_keypair
    _, bytes = Age::Bech32.decode(recipient.public_key.value, nil)
    bytes[1184 + 64] ^= 0x01_u8
    broken = Age::Bech32.encode(Age::MLKEM768P256TAGV2_RECIPIENT_HRP, bytes)
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Recipient.new(broken) }
  end

  it "rejects a recipient whose ML-KEM half has an unreduced coefficient" do
    _identity, recipient = mlkem768p256tag_keypair
    _, bytes = Age::Bech32.decode(recipient.public_key.value, nil)
    bytes[0] = 0xFF_u8
    bytes[1] = 0xFF_u8
    broken = Age::Bech32.encode(Age::MLKEM768P256TAGV2_RECIPIENT_HRP, bytes)
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Recipient.new(broken) }
  end

  it "rejects a file key that is not 16 bytes" do
    _identity, recipient = mlkem768p256tag_keypair
    assert_raises(ArgumentError) { recipient.wrap(Bytes.new(15)) }
  end

  it "writes a mlkem768p256tagv2 stanza with the full-hash tag" do
    _identity, recipient = mlkem768p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_equal "mlkem768p256tagv2", stanza.type
    assert_equal 2, stanza.args.size
    enc = Age::Format.b64_decode(stanza.args[1])
    assert_equal 1153, enc.size
    assert_equal 32, stanza.body.size
    _, bytes = Age::Bech32.decode(recipient.public_key.value, nil)
    expected = Age::TagV2.tag(Age::MLKEM768P256TAGV2_INFO, enc, Age::SHA256.digest(bytes))
    assert_equal Age::Format.b64_encode(expected), stanza.args[0]
  end
end

describe Age::MLKEM768P256TagV2Identity do
  it "derives the recipient from the identity" do
    identity, recipient = mlkem768p256tag_keypair
    assert_equal recipient.public_key.value, identity.public_key.value
  end

  it "rejects malformed identities" do
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Identity.new(Age.keygen.secret_key.value) }
    short = Age::Bech32.encode(Age::MLKEM768P256TAGV2_IDENTITY_HRP, Random::Secure.random_bytes(31)).upcase
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Identity.new(short) }
  end

  it "rejects a lowercase identity" do
    good = hybrid_identity_string(Random::Secure.random_bytes(32))
    assert_raises(Age::Error) { Age::MLKEM768P256TagV2Identity.new(good.downcase) }
  end

  it "rejects an overlength identity before decoding it" do
    assert_raises_message(Age::Error, "too long") do
      Age::MLKEM768P256TagV2Identity.new("AGE-SECRET-KEY-TAGPQ-1" + "A" * 10_000)
    end
  end

  it "caps a wrong-HRP identity error fragment" do
    hrp = "age-secret-key-tagpq-1" + "a" * 51
    wrong = Age::Bech32.encode(hrp, Bytes.empty).upcase
    error = assert_raises_message(Age::Error, /Invalid identity key HRP/) do
      Age::MLKEM768P256TagV2Identity.new(wrong)
    end
    assert error.message.to_s.bytesize < 150
    assert error.message.to_s.includes?("...")
  end

  it "round trips a file key" do
    identity, recipient = mlkem768p256tag_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    recovered = identity.unwrap([recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "accepts a legacy mlkem768p256tag stanza for the same key" do
    identity, recipient = mlkem768p256tag_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    stanza = hybrid_stanza("mlkem768p256tag", Age::MLKEM768P256TAG_INFO, Age::MLKEM768P256TAG_INFO, true, recipient, file_key)
    recovered = identity.unwrap([stanza])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "does not mix the v2 and legacy tag derivations" do
    identity, recipient = mlkem768p256tag_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    mixed = hybrid_stanza("mlkem768p256tagv2", Age::MLKEM768P256TAGV2_INFO, Age::MLKEM768P256TAG_INFO, true, recipient, file_key)
    assert_nil identity.unwrap([mixed])
    mixed = hybrid_stanza("mlkem768p256tag", Age::MLKEM768P256TAG_INFO, Age::MLKEM768P256TAGV2_INFO, false, recipient, file_key)
    assert_nil identity.unwrap([mixed])
  end

  it "returns nil for a stanza addressed to another key" do
    _first_identity, first_recipient = mlkem768p256tag_keypair
    second_identity, _second_recipient = mlkem768p256tag_keypair
    stanza = first_recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_nil second_identity.unwrap([stanza])
  end

  it "skips stanzas of other types" do
    identity, recipient = mlkem768p256tag_keypair
    other = Age::Format::Stanza.new("mlkem768x25519", ["x"], Bytes.new(3))
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    recovered = identity.unwrap([other, recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "rejects a stanza with the wrong shape" do
    identity, recipient = mlkem768p256tag_keypair
    good = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    tag, enc = good.args
    type = "mlkem768p256tagv2"

    bad = [
      Age::Format::Stanza.new(type, [tag], good.body),
      Age::Format::Stanza.new(type, [tag, enc, "extra"], good.body),
      Age::Format::Stanza.new(type, [Age::Format.b64_encode(Bytes.new(3)), enc], good.body),
      Age::Format::Stanza.new(type, [Age::Format.b64_encode(Bytes.new(5)), enc], good.body),
      Age::Format::Stanza.new(type, [tag, Age::Format.b64_encode(Bytes.new(1152))], good.body),
      Age::Format::Stanza.new(type, [tag, Age::Format.b64_encode(Bytes.new(1154))], good.body),
      Age::Format::Stanza.new(type, [tag, Age::Format.b64_encode(Bytes.new(1120))], good.body),
      Age::Format::Stanza.new(type, [tag, enc], good.body[0, 31]),
      Age::Format::Stanza.new(type, [tag, enc], good.body + Bytes.new(1)),
      Age::Format::Stanza.new(type, [tag + "=", enc], good.body),
      Age::Format::Stanza.new(type, [tag, enc + "="], good.body),
    ]
    bad.each do |stanza|
      assert_raises(Age::Error) { identity.unwrap([stanza]) }
    end
  end

  it "returns nil when the tag matches but the AEAD fails" do
    identity, recipient = mlkem768p256tag_keypair
    good = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    tampered = good.body.dup
    tampered[0] ^= 0x01_u8
    assert_nil identity.unwrap([Age::Format::Stanza.new("mlkem768p256tagv2", good.args, tampered)])
  end
end

describe "mlkem768p256tagv2 headers" do
  it "encrypts and decrypts through the public API" do
    identity, recipient = mlkem768p256tag_keypair
    plaintext = "mlkem768p256tagv2 round trip: 0123456789\n"
    ciphertext = Age.encrypt(plaintext, [recipient] of Age::Recipient)
    assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
  end

  it "reports the type as post-quantum and refuses to mix it with a classical recipient" do
    _identity, recipient = mlkem768p256tag_keypair
    assert recipient.postquantum?
    classical = Age::X25519Recipient.new(Age.keygen.public_key)
    assert_raises(Age::Error) { Age.encrypt("mixed", [recipient, classical] of Age::Recipient) }
    assert_raises(Age::Error) { Age.encrypt("mixed", [classical, recipient] of Age::Recipient) }
  end

  it "allows several post-quantum recipients together" do
    identity, recipient = mlkem768p256tag_keypair
    xwing = Age::MLKEM768X25519Recipient.new(Age.keygen_pq.public_key)
    sealed = Age.encrypt("only pq", [xwing, recipient] of Age::Recipient)
    assert_equal "only pq", Age.decrypt_string(sealed, identity)
  end

  it "raises Age::Error for a truncated file" do
    identity, recipient = mlkem768p256tag_keypair
    ciphertext = Age.encrypt("truncated", [recipient] of Age::Recipient)
    assert_raises(Age::Error) { Age.decrypt(ciphertext[0, ciphertext.size - 5], identity) }
  end
end

describe "mlkem768p256tagv2 age CLI interop" do
  it "decrypts a mlkem768p256tagv2 stanza the age CLI writes" do
    cli = mlkem768p256tag_cli
    skip_cli "age CLI not installed" unless cli

    identity, recipient = mlkem768p256tag_keypair
    unless mlkem768p256tag_cli_writes_v2?(recipient.public_key.value)
      skip_cli "age CLI does not write mlkem768p256tagv2 stanzas (needs age v1.4.0 or later)"
    end

    plaintext = Random::Secure.random_bytes(777)
    captured = IO::Memory.new
    status = Process.run(cli, args: ["-e", "-r", recipient.public_key.value],
      input: IO::Memory.new(plaintext), output: captured, error: Process::Redirect::Close)
    assert status.success?, "age failed to encrypt to the mlkem768p256tagv2 recipient"
    assert_equal plaintext.hexstring, Age.decrypt(captured.to_slice, identity).hexstring
  end

  it "decrypts a file the age CLI writes for the age-plugin-tagtest recipient" do
    cli = mlkem768p256tag_cli
    skip_cli "age CLI not installed" unless cli
    unless mlkem768p256tag_cli_writes_v2?(MLKEM768P256TAGV2_TAGTEST_RECIPIENT)
      skip_cli "age CLI does not write mlkem768p256tagv2 stanzas (needs age v1.4.0 or later)"
    end

    identity = Age::MLKEM768P256TagV2Identity.new(hybrid_identity_string(hybrid_tagtest_seed))
    captured = IO::Memory.new
    status = Process.run(cli, args: ["-e", "-r", MLKEM768P256TAGV2_TAGTEST_RECIPIENT],
      input: IO::Memory.new("tagtest pq"), output: captured, error: Process::Redirect::Close)
    assert status.success?
    assert_equal "tagtest pq", Age.decrypt_string(captured.to_slice, identity)
  end
end

# Recorded with age v1.3.0, the last release that writes the legacy stanzas
# (CI pins v1.4.0, which writes only v2). The key file holds the shard-only
# AGE-SECRET-KEY-TAGPQ-1 identity the CLI encrypted to.
describe "legacy mlkem768p256tag stanza written by age v1.3.0" do
  it "decrypts with the v2 identity" do
    secret = File.read_lines(File.join(__DIR__, "testdata", "legacy_mlkem768p256tag.key"))
      .find!(&.starts_with?("AGE-SECRET-KEY-"))
    file = File.read(File.join(__DIR__, "testdata", "legacy_mlkem768p256tag.age")).to_slice
    assert String.new(file).includes?("\n-> mlkem768p256tag ")
    assert_equal "Hello from age v1.3.0 legacy tagged stanzas!\n",
      Age.decrypt_string(file, Age::MLKEM768P256TagV2Identity.new(secret))
  end
end

private def hybrid_assert_offcurve_raises(type : String, info : String, legacy : Bool) : Nil
  identity, recipient = mlkem768p256tag_keypair
  good = hybrid_stanza(type, info, info, legacy, recipient, Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
  enc = Age::Format.b64_decode(good.args[1])
  enc[1088 + 64] ^= 0x01_u8
  _, bytes = Age::Bech32.decode(recipient.public_key.value, nil)
  hash = legacy ? Age::SHA256.digest(bytes[1184..])[0, 4] : Age::SHA256.digest(bytes)
  tag = Age::TagV2.tag(info, enc, hash)
  stanza = Age::Format::Stanza.new(type, [Age::Format.b64_encode(tag), Age::Format.b64_encode(enc)], good.body)
  raised = begin
    identity.unwrap([stanza])
    false
  rescue Age::Error
    true
  end
  raise "expected Age::Error for an off-curve #{type} enc" unless raised
end

private def hybrid_assert_corrupt_body_skipped(type : String, info : String, legacy : Bool) : Nil
  identity, recipient = mlkem768p256tag_keypair
  file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
  bad = hybrid_stanza(type, info, info, legacy, recipient, Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
  bad_body = bad.body.dup
  bad_body[0] ^= 0x01_u8
  corrupted = Age::Format::Stanza.new(type, bad.args, bad_body)
  valid = hybrid_stanza(type, info, info, legacy, recipient, file_key)
  recovered = identity.unwrap([corrupted, valid]) || raise "unwrap returned nil"
  raise "wrong file key for #{type}" unless recovered == file_key
end

describe "mlkem768p256tagv2 decapsulation versus AEAD failures" do
  it "raises for a tagged mlkem768p256tagv2 stanza whose P-256 half is off the curve" do
    hybrid_assert_offcurve_raises("mlkem768p256tagv2", Age::MLKEM768P256TAGV2_INFO, false)
  end

  it "raises for a tagged legacy mlkem768p256tag stanza whose P-256 half is off the curve" do
    hybrid_assert_offcurve_raises("mlkem768p256tag", Age::MLKEM768P256TAG_INFO, true)
  end

  it "skips a tagged mlkem768p256tagv2 stanza with a corrupted body and uses a later valid one" do
    hybrid_assert_corrupt_body_skipped("mlkem768p256tagv2", Age::MLKEM768P256TAGV2_INFO, false)
  end

  it "skips a tagged legacy mlkem768p256tag stanza with a corrupted body and uses a later valid one" do
    hybrid_assert_corrupt_body_skipped("mlkem768p256tag", Age::MLKEM768P256TAG_INFO, true)
  end
end
