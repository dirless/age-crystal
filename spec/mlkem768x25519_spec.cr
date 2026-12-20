require "./support/minitest_helper"
require "../src/age/mlkem768x25519"

# age v1.1.0, "The MLKEM768-X25519 (i.e. X-Wing) hybrid post-quantum recipient
# type": the published example identity and the recipient it computes to, which
# between them pin the whole chain (SHAKE256 seed expansion, ML-KEM-768 key
# generation, X25519 key generation and the Bech32 encodings).
MLKEM_EXAMPLE_IDENTITY =
  "AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0" \
  "H3SK3ZQFR"

MLKEM_EXAMPLE_RECIPIENT =
  "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrq" \
  "tzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jv" \
  "ev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj" \
  "3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3" \
  "ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479z" \
  "rxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs" \
  "9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq" \
  "6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s" \
  "8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafn" \
  "et8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8u" \
  "sfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a" \
  "2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk979" \
  "0rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3" \
  "xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kt" \
  "e03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q" \
  "5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkx" \
  "tmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7" \
  "ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrh" \
  "fuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0j" \
  "tj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k" \
  "2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5" \
  "yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lw" \
  "g3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk" \
  "3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgm" \
  "xmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5h" \
  "pn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe" \
  "5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6y" \
  "vm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqd" \
  "kmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k"

private def mlkem_keypair : {Age::MLKEM768X25519Identity, Age::MLKEM768X25519Recipient}
  seed = Random::Secure.random_bytes(32)
  identity = Age::MLKEM768X25519Identity.new(
    Age::Bech32.encode(Age::MLKEM768X25519_IDENTITY_HRP, seed).upcase)
  {identity, Age::MLKEM768X25519Recipient.new(identity.public_key)}
end

private def mlkem_cli : String?
  Process.find_executable("age")
end

# Whether the installed age CLI can wrap a stanza for this recipient type. age
# 1.2.1 predates the PQ types and only knows "pq" as a plugin name, so the live
# interop group skips unless a CLI (or plugin) really supports it.
private def mlkem_cli_supports?(recipient : String) : Bool
  cli = mlkem_cli
  return false unless cli
  status = Process.run(cli, args: ["-e", "-r", recipient],
    input: IO::Memory.new("x"),
    output: Process::Redirect::Close,
    error: Process::Redirect::Close)
  status.success?
end

describe Age::MLKEM768X25519Recipient do
  it "parses the specification example recipient" do
    recipient = Age::MLKEM768X25519Recipient.new(MLKEM_EXAMPLE_RECIPIENT)
    assert_equal MLKEM_EXAMPLE_RECIPIENT, recipient.public_key.value
  end

  it "decodes the specification example recipient to an X-Wing encapsulation key" do
    hrp, bytes = Age::Bech32.decode(MLKEM_EXAMPLE_RECIPIENT, nil)
    assert_equal "age1pq", hrp
    assert_equal 1216, bytes.size
  end

  it "rejects a recipient with the wrong HRP" do
    other = Age::Bech32.encode("age", Random::Secure.random_bytes(32))
    assert_raises(Age::Error) { Age::MLKEM768X25519Recipient.new(other) }
  end

  it "rejects a recipient with the wrong payload length" do
    short = Age::Bech32.encode(Age::MLKEM768X25519_RECIPIENT_HRP, Random::Secure.random_bytes(1215))
    assert_raises(Age::Error) { Age::MLKEM768X25519Recipient.new(short) }
  end

  it "rejects a truncated or corrupted recipient string" do
    assert_raises(Age::Error) { Age::MLKEM768X25519Recipient.new(MLKEM_EXAMPLE_RECIPIENT[0, 100]) }
    corrupted = MLKEM_EXAMPLE_RECIPIENT[0, MLKEM_EXAMPLE_RECIPIENT.size - 1] + "q"
    assert_raises(Age::Error) { Age::MLKEM768X25519Recipient.new(corrupted) }
    assert_raises(Age::Error) { Age::MLKEM768X25519Recipient.new(MLKEM_EXAMPLE_RECIPIENT.upcase) }
  end

  it "rejects an overlength recipient before decoding it" do
    assert_raises_message(Age::Error, "too long") do
      Age::MLKEM768X25519Recipient.new("age1pq1" + "q" * 10_000)
    end
  end

  it "caps a wrong-HRP recipient error fragment" do
    # A valid Bech32 string under a different HRP that still starts with the
    # recipient prefix, short enough to reach the HRP check.
    wrong = Age::Bech32.encode("age1pq1" + "a" * 500, Bytes.empty)
    error = assert_raises_message(Age::Error, /Invalid recipient key HRP/) do
      Age::MLKEM768X25519Recipient.new(wrong)
    end
    assert error.message.to_s.bytesize < 150
    assert error.message.to_s.includes?("...")
  end

  it "rejects a file key that is not 16 bytes" do
    _identity, recipient = mlkem_keypair

    assert_raises(ArgumentError) { recipient.wrap(Bytes.new(15)) }
  end

  it "wraps a file key into the two-argument stanza" do
    _identity, recipient = mlkem_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    stanza = recipient.wrap(file_key)

    assert_equal "mlkem768x25519", stanza.type
    assert_equal 1, stanza.args.size
    assert_equal 1120, Age::Format.b64_decode(stanza.args[0]).size
    assert_equal 32, stanza.body.size
  end
end

describe Age::MLKEM768X25519Identity do
  it "derives the specification example recipient from the example identity" do
    identity = Age::MLKEM768X25519Identity.new(MLKEM_EXAMPLE_IDENTITY)
    assert_equal MLKEM_EXAMPLE_RECIPIENT, identity.public_key.value
  end

  it "derives the recipient from a random identity" do
    identity, recipient = mlkem_keypair
    assert_equal recipient.public_key.value, identity.public_key.value
  end

  it "returns an equal public key on every call" do
    identity = Age::MLKEM768X25519Identity.new(MLKEM_EXAMPLE_IDENTITY)
    first = identity.public_key

    assert_equal MLKEM_EXAMPLE_RECIPIENT, first.value
    assert_equal first, identity.public_key
    assert_equal MLKEM_EXAMPLE_RECIPIENT, identity.public_key.value
  end

  it "round trips a file key" do
    identity, recipient = mlkem_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    recovered = identity.unwrap([recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "rejects an identity with the wrong HRP" do
    assert_raises(Age::Error) do
      Age::MLKEM768X25519Identity.new(Age.keygen.secret_key.value)
    end
  end

  it "rejects an identity with the wrong payload length" do
    assert_raises(Age::Error) do
      Age::MLKEM768X25519Identity.new(
        Age::Bech32.encode(Age::MLKEM768X25519_IDENTITY_HRP, Random::Secure.random_bytes(31)).upcase)
    end
  end

  it "rejects an identity with a corrupted checksum" do
    good = Age::Bech32.encode(Age::MLKEM768X25519_IDENTITY_HRP, Random::Secure.random_bytes(32)).upcase
    bad = good[0, good.size - 1] + (good[-1] == 'Q' ? 'P' : 'Q')
    assert_raises(Age::Error) { Age::MLKEM768X25519Identity.new(bad) }
  end

  it "rejects an overlength identity before decoding it" do
    assert_raises_message(Age::Error, "too long") do
      Age::MLKEM768X25519Identity.new("AGE-SECRET-KEY-PQ-1" + "A" * 10_000)
    end
  end

  it "caps a wrong-HRP identity error fragment" do
    hrp = "age-secret-key-pq-1" + "a" * 51
    wrong = Age::Bech32.encode(hrp, Bytes.empty).upcase
    error = assert_raises_message(Age::Error, /Invalid identity key HRP/) do
      Age::MLKEM768X25519Identity.new(wrong)
    end
    assert error.message.to_s.bytesize < 150
    assert error.message.to_s.includes?("...")
  end

  it "returns nil for a stanza addressed to another key" do
    _first_identity, first_recipient = mlkem_keypair
    second_identity, _second_recipient = mlkem_keypair
    stanza = first_recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_nil second_identity.unwrap([stanza])
  end

  it "skips stanzas of other types" do
    identity, _recipient = mlkem_keypair
    foreign = Age::Format::Stanza.new("X25519", ["AAAA"], Bytes.new(32))
    assert_nil identity.unwrap([foreign])
  end

  it "rejects a stanza with the wrong argument count" do
    identity, recipient = mlkem_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519", [] of String, stanza.body)])
    end
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519", stanza.args + ["AAAA"], stanza.body)])
    end
  end

  it "rejects a stanza whose encapsulated key is not 1120 bytes" do
    identity, recipient = mlkem_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519",
        [Age::Format.b64_encode(Bytes.new(1119))], stanza.body)])
    end
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519",
        [Age::Format.b64_encode(Bytes.new(1121))], stanza.body)])
    end
  end

  it "rejects a stanza whose body is not 32 bytes" do
    identity, recipient = mlkem_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519", stanza.args, Bytes.new(31))])
    end
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519", stanza.args, Bytes.new(33))])
    end
  end

  it "rejects non-canonical base64 in a stanza argument" do
    identity, recipient = mlkem_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("mlkem768x25519", [stanza.args[0] + "="], stanza.body)])
    end
  end

  it "returns nil for a corrupted encapsulated key" do
    identity, recipient = mlkem_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    enc = Age::Format.b64_decode(stanza.args[0]).dup
    enc[0] ^= 0x01_u8
    assert_nil identity.unwrap([Age::Format::Stanza.new("mlkem768x25519",
      [Age::Format.b64_encode(enc)], stanza.body)])
  end
end

describe "mlkem768x25519 headers" do
  it "encrypts and decrypts through the public API" do
    identity, recipient = mlkem_keypair
    plaintext = "mlkem768x25519 round trip: 0123456789\n"
    ciphertext = Age.encrypt(plaintext, [recipient] of Age::Recipient)
    assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
  end

  it "decrypts a mixed-recipient header written by someone else" do
    # Age.encrypt refuses to mix a post-quantum recipient with a classical one,
    # but a file written by another implementation may still contain both, so
    # the identity has to skip the stanza that is not hers.
    keypair = Age.keygen
    identity, recipient = mlkem_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    stanzas = [Age::X25519Recipient.new(keypair.public_key).wrap(file_key), recipient.wrap(file_key)]

    io = IO::Memory.new
    io.write(Age::Format.write_header(stanzas, file_key).to_slice)
    Age::Stream.encrypt(file_key, IO::Memory.new("mixed header"), io)

    assert_equal "mixed header", Age.decrypt_string(io.to_slice, keypair)
    assert_equal "mixed header", Age.decrypt_string(io.to_slice, identity)
  end

  it "treats a low-order ct_X as a hard error, like Go, even before a valid stanza" do
    identity, recipient = mlkem_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    good = recipient.wrap(file_key)
    enc = Age::Format.b64_decode(good.args[0]).dup
    enc[1088, 32].fill(0_u8) # all-zero X25519 ephemeral: low-order
    bad = Age::Format::Stanza.new("mlkem768x25519", [Age::Format.b64_encode(enc)], good.body)

    io = IO::Memory.new
    io.write(Age::Format.write_header([bad, good], file_key).to_slice)
    Age::Stream.encrypt(file_key, IO::Memory.new("hostile"), io)

    assert_raises(Age::LowOrderError) { identity.unwrap([bad, good]) }
    assert_raises(Age::Error) { Age.decrypt_string(io.to_slice, identity) }
  end

  it "raises Age::Error for a truncated file" do
    identity, recipient = mlkem_keypair
    ciphertext = Age.encrypt("truncated", [recipient] of Age::Recipient)
    assert_raises(Age::Error) { Age.decrypt(ciphertext[0, ciphertext.size - 5], identity) }
    assert_raises(Age::Error) { Age.decrypt(Bytes.new(0), identity) }
  end
end

describe "mlkem768x25519 age CLI interop" do
  it "writes a stanza the age CLI can decrypt" do
    cli = mlkem_cli
    skip_cli "age CLI not installed" unless cli

    identity_string = Age::Bech32.encode(
      Age::MLKEM768X25519_IDENTITY_HRP, Random::Secure.random_bytes(32)).upcase
    identity = Age::MLKEM768X25519Identity.new(identity_string)
    recipient = Age::MLKEM768X25519Recipient.new(identity.public_key)
    unless mlkem_cli_supports?(recipient.public_key.value)
      skip_cli "age CLI does not support mlkem768x25519 recipients"
    end

    plaintext = Random::Secure.random_bytes(1_000)
    ciphertext = Age.encrypt(plaintext, [recipient] of Age::Recipient)
    File.tempfile("mlkem-identity") do |file|
      file.print identity_string
      file.flush
      captured = IO::Memory.new
      status = Process.run(cli, args: ["-d", "-i", file.path],
        input: IO::Memory.new(ciphertext), output: captured, error: Process::Redirect::Close)
      assert status.success?, "age failed to decrypt the mlkem768x25519 stanza"
      assert_equal plaintext.hexstring, captured.to_slice.hexstring
    end
  end

  it "decrypts a stanza the age CLI writes" do
    cli = mlkem_cli
    skip_cli "age CLI not installed" unless cli

    identity, recipient = mlkem_keypair
    unless mlkem_cli_supports?(recipient.public_key.value)
      skip_cli "age CLI does not support mlkem768x25519 recipients"
    end

    plaintext = Random::Secure.random_bytes(777)
    captured = IO::Memory.new
    status = Process.run(cli, args: ["-e", "-r", recipient.public_key.value],
      input: IO::Memory.new(plaintext), output: captured, error: Process::Redirect::Close)
    assert status.success?, "age failed to encrypt to the mlkem768x25519 recipient"
    assert_equal plaintext.hexstring, Age.decrypt(captured.to_slice, identity).hexstring
  end
end

describe "post-quantum recipient mixing" do
  it "reports mlkem768x25519 as post-quantum and X25519 as classical" do
    identity = Age::MLKEM768X25519Identity.new(MLKEM_EXAMPLE_IDENTITY)
    assert Age::MLKEM768X25519Recipient.new(identity.public_key).postquantum?
    refute Age::X25519Recipient.new(Age.keygen.public_key).postquantum?
  end

  it "refuses to mix a post-quantum recipient with a classical one" do
    identity = Age::MLKEM768X25519Identity.new(MLKEM_EXAMPLE_IDENTITY)
    pq = Age::MLKEM768X25519Recipient.new(identity.public_key)
    classical = Age::X25519Recipient.new(Age.keygen.public_key)

    assert_raises(Age::Error) do
      Age.encrypt("mixed", [pq, classical] of Age::Recipient)
    end
  end

  it "allows several post-quantum recipients together" do
    identity = Age::MLKEM768X25519Identity.new(MLKEM_EXAMPLE_IDENTITY)
    pq = Age::MLKEM768X25519Recipient.new(identity.public_key)

    sealed = Age.encrypt("only pq", [pq, pq] of Age::Recipient)
    assert_equal "only pq", Age.decrypt_string(sealed, identity)
  end
end
