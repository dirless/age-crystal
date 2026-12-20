require "./support/minitest_helper"
require "../src/age/p256tagv2"

# C2SP/C2SP#402 (still an open spec PR; age v1.4.0 implements it), "p256tagv2 recipient stanza": the
# published example recipient, encapsulated key and tag. The same vectors are
# pinned by tag_test.go in age v1.4.0 (TestTagVectors).
P256TAGV2_VECTOR_RECIPIENT =
  "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
P256TAGV2_VECTOR_TAG = "idJmVA"
P256TAGV2_VECTOR_ENC =
  "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo"

# age v1.4.0 tag/internal/age-plugin-tagtest: the identity filippo.io/hpke
# DeriveKeyPair derives from the seed "age-plugin-tagtest", and the recipient
# string age v1.4.0 hardcodes (and checks at start-up) for it.
P256TAGV2_TAGTEST_RECIPIENT =
  "age1tag1qwe0kafsjrar4txm6heqnhpfuggzr0gvznz7fvygxrlq90u5mq2pysxtw6h"

private def p256tagv2_keypair : {Age::P256TagV2Identity, Age::P256TagV2Recipient}
  private_key = Random::Secure.random_bytes(32)
  identity = Age::P256TagV2Identity.new(
    Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, private_key).upcase)
  {identity, Age::P256TagV2Recipient.new(identity.public_key)}
end

# Build a stanza by hand: HPKE seal with an explicit info string and tag.
private def p256tag_stanza(type : String, info : String, tag_label : String, tag_hash_size : Int32,
                           recipient : Age::P256TagV2Recipient, file_key : Bytes) : Age::Format::Stanza
  _, compressed = Age::Bech32.decode(recipient.public_key.value)
  enc, body = Age::HPKE::P256Suite.seal(compressed, info.to_slice, Bytes.new(0), file_key)
  hash = Age::SHA256.digest(compressed)[0, tag_hash_size]
  tag = Age::TagV2.tag(tag_label, enc, hash)
  Age::Format::Stanza.new(type, [Age::Format.b64_encode(tag), Age::Format.b64_encode(enc)], body)
end

private def p256tagv2_cli : String?
  Process.find_executable("age")
end

# Whether the installed age CLI writes a p256tagv2 stanza for this recipient
# (age v1.4.0 and later; v1.3.x writes the legacy p256tag).
private def p256tagv2_cli_writes_v2?(recipient : String) : Bool
  cli = p256tagv2_cli
  return false unless cli
  captured = IO::Memory.new
  status = Process.run(cli, args: ["-e", "-r", recipient],
    input: IO::Memory.new("x"), output: captured, error: Process::Redirect::Close)
  status.success? && String.new(captured.to_slice).includes?("\n-> p256tagv2 ")
end

describe "p256tagv2 published vectors" do
  it "computes the specification example tag" do
    _, compressed = Age::Bech32.decode(P256TAGV2_VECTOR_RECIPIENT)
    enc = Age::Format.b64_decode(P256TAGV2_VECTOR_ENC)
    tag = Age::TagV2.tag(Age::P256TAGV2_INFO, enc, Age::SHA256.digest(compressed))
    assert_equal P256TAGV2_VECTOR_TAG, Age::Format.b64_encode(tag)
  end

  it "does not compute the specification example tag with the legacy truncated hash" do
    _, compressed = Age::Bech32.decode(P256TAGV2_VECTOR_RECIPIENT)
    enc = Age::Format.b64_decode(P256TAGV2_VECTOR_ENC)
    legacy = Age::TagV2.tag(Age::P256TAG_INFO, enc, Age::SHA256.digest(compressed)[0, 4])
    refute_equal P256TAGV2_VECTOR_TAG, Age::Format.b64_encode(legacy)
  end

  it "derives the age-plugin-tagtest recipient from its seed" do
    _, public_key = Age::HPKE::P256Suite.derive_keypair("age-plugin-tagtest".to_slice)
    compressed = Age::P256.compress(public_key)
    assert_equal P256TAGV2_TAGTEST_RECIPIENT, Age::Bech32.encode(Age::P256TAG_RECIPIENT_HRP, compressed)
  end
end

describe Age::P256TagV2Recipient do
  it "parses the specification example recipient" do
    recipient = Age::P256TagV2Recipient.new(P256TAGV2_VECTOR_RECIPIENT)
    assert_equal P256TAGV2_VECTOR_RECIPIENT, recipient.public_key.value
    refute recipient.postquantum?
  end

  it "rejects a recipient with the wrong HRP or length or point" do
    assert_raises(Age::Error) { Age::P256TagV2Recipient.new(Age::Bech32.encode("age", Random::Secure.random_bytes(33))) }
    short = Age::Bech32.encode(Age::P256TAG_RECIPIENT_HRP, Random::Secure.random_bytes(32))
    assert_raises(Age::Error) { Age::P256TagV2Recipient.new(short) }
    bytes = Bytes.new(33)
    bytes[0] = 0x02_u8
    bytes[32] = 0x01_u8
    assert_raises(Age::Error) { Age::P256TagV2Recipient.new(Age::Bech32.encode(Age::P256TAG_RECIPIENT_HRP, bytes)) }
    assert_raises(Age::Error) { Age::P256TagV2Recipient.new("") }
  end

  it "rejects a file key that is not 16 bytes" do
    _identity, recipient = p256tagv2_keypair
    assert_raises(ArgumentError) { recipient.wrap(Bytes.new(15)) }
  end

  it "writes a p256tagv2 stanza with the full-hash tag" do
    _identity, recipient = p256tagv2_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_equal "p256tagv2", stanza.type
    assert_equal 2, stanza.args.size
    assert_equal 4, Age::Format.b64_decode(stanza.args[0]).size
    enc = Age::Format.b64_decode(stanza.args[1])
    assert_equal 65, enc.size
    assert_equal 32, stanza.body.size

    _, compressed = Age::Bech32.decode(recipient.public_key.value)
    expected = Age::TagV2.tag(Age::P256TAGV2_INFO, enc, Age::SHA256.digest(compressed))
    assert_equal Age::Format.b64_encode(expected), stanza.args[0]
  end
end

describe Age::P256TagV2Identity do
  it "derives the recipient from the identity" do
    identity, recipient = p256tagv2_keypair
    assert_equal recipient.public_key.value, identity.public_key.value
  end

  it "rejects malformed identities" do
    assert_raises(Age::Error) { Age::P256TagV2Identity.new(Age.keygen.secret_key.value) }
    short = Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, Random::Secure.random_bytes(31)).upcase
    assert_raises(Age::Error) { Age::P256TagV2Identity.new(short) }
  end

  it "rejects a lowercase identity" do
    good = Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, Random::Secure.random_bytes(32)).upcase
    assert_raises(Age::Error) { Age::P256TagV2Identity.new(good.downcase) }
  end

  it "round trips a file key" do
    identity, recipient = p256tagv2_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    recovered = identity.unwrap([recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "accepts a legacy p256tag stanza for the same key" do
    identity, recipient = p256tagv2_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    stanza = p256tag_stanza("p256tag", Age::P256TAG_INFO, Age::P256TAG_INFO, 4, recipient, file_key)
    recovered = identity.unwrap([stanza])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "does not accept a v2 tag under the v1 label or the other way round" do
    identity, recipient = p256tagv2_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    # A p256tagv2 stanza whose tag was computed the legacy way is a mismatch.
    mixed = p256tag_stanza("p256tagv2", Age::P256TAGV2_INFO, Age::P256TAG_INFO, 4, recipient, file_key)
    assert_nil identity.unwrap([mixed])
    # A legacy stanza with the v2 full-hash tag is a mismatch as well.
    mixed = p256tag_stanza("p256tag", Age::P256TAG_INFO, Age::P256TAGV2_INFO, 32, recipient, file_key)
    assert_nil identity.unwrap([mixed])
  end

  it "returns nil for a stanza addressed to another key" do
    _first_identity, first_recipient = p256tagv2_keypair
    second_identity, _second_recipient = p256tagv2_keypair
    stanza = first_recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_nil second_identity.unwrap([stanza])
  end

  it "skips stanzas of other types, including a malformed one" do
    identity, recipient = p256tagv2_keypair
    other = Age::Format::Stanza.new("X25519", ["x"], Bytes.new(3))
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    recovered = identity.unwrap([other, recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "rejects a stanza with the wrong shape" do
    identity, recipient = p256tagv2_keypair
    good = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    tag, enc = good.args

    bad = [
      Age::Format::Stanza.new("p256tagv2", [tag], good.body),
      Age::Format::Stanza.new("p256tagv2", [tag, enc, "extra"], good.body),
      Age::Format::Stanza.new("p256tagv2", [Age::Format.b64_encode(Bytes.new(3)), enc], good.body),
      Age::Format::Stanza.new("p256tagv2", [Age::Format.b64_encode(Bytes.new(5)), enc], good.body),
      Age::Format::Stanza.new("p256tagv2", [tag, Age::Format.b64_encode(Bytes.new(64))], good.body),
      Age::Format::Stanza.new("p256tagv2", [tag, Age::Format.b64_encode(Bytes.new(66))], good.body),
      Age::Format::Stanza.new("p256tagv2", [tag, enc], good.body[0, 31]),
      Age::Format::Stanza.new("p256tagv2", [tag, enc], good.body + Bytes.new(1)),
      Age::Format::Stanza.new("p256tag", [tag], good.body),
    ]
    bad.each do |stanza|
      assert_raises(Age::Error) { identity.unwrap([stanza]) }
    end
  end

  it "rejects non-canonical base64 in a stanza argument" do
    identity, recipient = p256tagv2_keypair
    good = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    tag, enc = good.args
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("p256tagv2", [tag + "=", enc], good.body)])
    end
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("p256tagv2", [tag, enc + "="], good.body)])
    end
  end

  it "returns nil when the tag matches but the AEAD fails" do
    identity, recipient = p256tagv2_keypair
    good = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    tampered = good.body.dup
    tampered[0] ^= 0x01_u8
    assert_nil identity.unwrap([Age::Format::Stanza.new("p256tagv2", good.args, tampered)])
  end
end

describe "p256tagv2 headers" do
  it "encrypts and decrypts through the public API" do
    identity, recipient = p256tagv2_keypair
    plaintext = "p256tagv2 round trip: 0123456789\n"
    ciphertext = Age.encrypt(plaintext, [recipient] of Age::Recipient)
    assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
  end

  it "decrypts a mixed-recipient header" do
    keypair = Age.keygen
    identity, recipient = p256tagv2_keypair
    recipients = [] of Age::Recipient
    recipients << Age::X25519Recipient.new(keypair.public_key)
    recipients << recipient

    ciphertext = Age.encrypt("mixed header", recipients)
    assert_equal "mixed header", Age.decrypt_string(ciphertext, keypair)
    assert_equal "mixed header", Age.decrypt_string(ciphertext, identity)
  end

  it "raises Age::Error for a truncated file" do
    identity, recipient = p256tagv2_keypair
    ciphertext = Age.encrypt("truncated", [recipient] of Age::Recipient)
    assert_raises(Age::Error) { Age.decrypt(ciphertext[0, ciphertext.size - 5], identity) }
    assert_raises(Age::Error) { Age.decrypt(Bytes.new(0), identity) }
  end
end

describe "p256tagv2 age CLI interop" do
  it "decrypts a p256tagv2 stanza the age CLI writes" do
    cli = p256tagv2_cli
    skip_cli "age CLI not installed" unless cli

    identity, recipient = p256tagv2_keypair
    unless p256tagv2_cli_writes_v2?(recipient.public_key.value)
      skip_cli "age CLI does not write p256tagv2 stanzas (needs age v1.4.0 or later)"
    end

    plaintext = Random::Secure.random_bytes(777)
    captured = IO::Memory.new
    status = Process.run(cli, args: ["-e", "-r", recipient.public_key.value],
      input: IO::Memory.new(plaintext), output: captured, error: Process::Redirect::Close)
    assert status.success?, "age failed to encrypt to the p256tagv2 recipient"
    assert_equal plaintext.hexstring, Age.decrypt(captured.to_slice, identity).hexstring
  end

  it "decrypts a file the age CLI writes for the age-plugin-tagtest recipient" do
    cli = p256tagv2_cli
    skip_cli "age CLI not installed" unless cli
    unless p256tagv2_cli_writes_v2?(P256TAGV2_TAGTEST_RECIPIENT)
      skip_cli "age CLI does not write p256tagv2 stanzas (needs age v1.4.0 or later)"
    end

    private_key, _ = Age::HPKE::P256Suite.derive_keypair("age-plugin-tagtest".to_slice)
    identity = Age::P256TagV2Identity.new(Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, private_key).upcase)
    assert_equal P256TAGV2_TAGTEST_RECIPIENT, identity.public_key.value

    captured = IO::Memory.new
    status = Process.run(cli, args: ["-e", "-r", P256TAGV2_TAGTEST_RECIPIENT],
      input: IO::Memory.new("tagtest"), output: captured, error: Process::Redirect::Close)
    assert status.success?
    assert_equal "tagtest", Age.decrypt_string(captured.to_slice, identity)
  end
end

# Recorded with age v1.3.0, the last release that writes the legacy stanzas
# (CI pins v1.4.0, which writes only v2). The key file holds the shard-only
# AGE-SECRET-KEY-TAG-1 identity the CLI encrypted to.
describe "legacy p256tag stanza written by age v1.3.0" do
  it "decrypts with the v2 identity" do
    secret = File.read_lines(File.join(__DIR__, "testdata", "legacy_p256tag.key"))
      .find!(&.starts_with?("AGE-SECRET-KEY-"))
    file = File.read(File.join(__DIR__, "testdata", "legacy_p256tag.age")).to_slice
    assert String.new(file).includes?("\n-> p256tag ")
    assert_equal "Hello from age v1.3.0 legacy tagged stanzas!\n",
      Age.decrypt_string(file, Age::P256TagV2Identity.new(secret))
  end
end

private def p256tagv2_assert_offcurve_raises(type : String, info : String, hash_size : Int32) : Nil
  identity, recipient = p256tagv2_keypair
  good = p256tag_stanza(type, info, info, hash_size, recipient, Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
  enc = Age::Format.b64_decode(good.args[1])
  enc[enc.size - 1] ^= 0x01_u8
  _, compressed = Age::Bech32.decode(recipient.public_key.value)
  tag = Age::TagV2.tag(info, enc, Age::SHA256.digest(compressed)[0, hash_size])
  stanza = Age::Format::Stanza.new(type, [Age::Format.b64_encode(tag), Age::Format.b64_encode(enc)], good.body)
  raised = begin
    identity.unwrap([stanza])
    false
  rescue Age::Error
    true
  end
  raise "expected Age::Error for an off-curve #{type} enc" unless raised
end

private def p256tagv2_assert_corrupt_body_skipped(type : String, info : String, hash_size : Int32) : Nil
  identity, recipient = p256tagv2_keypair
  file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
  bad = p256tag_stanza(type, info, info, hash_size, recipient, Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
  bad_body = bad.body.dup
  bad_body[0] ^= 0x01_u8
  corrupted = Age::Format::Stanza.new(type, bad.args, bad_body)
  valid = p256tag_stanza(type, info, info, hash_size, recipient, file_key)
  recovered = identity.unwrap([corrupted, valid]) || raise "unwrap returned nil"
  raise "wrong file key for #{type}" unless recovered == file_key
end

describe "p256tagv2 decapsulation versus AEAD failures" do
  it "raises for a tagged p256tagv2 stanza whose encapsulated key is off the curve" do
    p256tagv2_assert_offcurve_raises("p256tagv2", Age::P256TAGV2_INFO, 32)
  end

  it "raises for a tagged legacy p256tag stanza whose encapsulated key is off the curve" do
    p256tagv2_assert_offcurve_raises("p256tag", Age::P256TAG_INFO, 4)
  end

  it "skips a tagged p256tagv2 stanza with a corrupted body and uses a later valid one" do
    p256tagv2_assert_corrupt_body_skipped("p256tagv2", Age::P256TAGV2_INFO, 32)
  end

  it "skips a tagged legacy p256tag stanza with a corrupted body and uses a later valid one" do
    p256tagv2_assert_corrupt_body_skipped("p256tag", Age::P256TAG_INFO, 4)
  end
end
