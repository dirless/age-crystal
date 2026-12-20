require "./support/minitest_helper"
require "../src/age/p256tag"

# age v1.1.0, "The tagged recipient types": the published example p256tag
# recipient, a P-256 public key in 33-byte compressed form under HRP "age1tag".
P256TAG_EXAMPLE_RECIPIENT =
  "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"

private def p256tag_keypair : {Age::P256TagIdentity, Age::P256TagRecipient}
  private_key = Random::Secure.random_bytes(32)
  identity = Age::P256TagIdentity.new(
    Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, private_key).upcase)
  {identity, Age::P256TagRecipient.new(identity.public_key)}
end

private def p256tag_cli : String?
  Process.find_executable("age")
end

# Whether the installed age CLI writes a v1 "p256tag" stanza for this
# recipient. age 1.2.1 predates the tagged types, and age 1.4.0 and later write
# "p256tagv2" instead, which this shard does not implement yet; the live
# interop test skips for both.
private def p256tag_cli_supports?(recipient : String) : Bool
  cli = p256tag_cli
  return false unless cli
  captured = IO::Memory.new
  status = Process.run(cli, args: ["-e", "-r", recipient],
    input: IO::Memory.new("x"),
    output: captured,
    error: Process::Redirect::Close)
  status.success? && String.new(captured.to_slice).includes?("\n-> p256tag ")
end

describe Age::P256TagRecipient do
  it "parses the specification example recipient" do
    recipient = Age::P256TagRecipient.new(P256TAG_EXAMPLE_RECIPIENT)
    assert_equal P256TAG_EXAMPLE_RECIPIENT, recipient.public_key.value
  end

  it "rejects a recipient with the wrong HRP" do
    # A plain age recipient string is not a p256tag one.
    other = Age::Bech32.encode("age", Random::Secure.random_bytes(33))
    assert_raises(Age::Error) { Age::P256TagRecipient.new(other) }
  end

  it "rejects a recipient with the wrong payload length" do
    short = Age::Bech32.encode(Age::P256TAG_RECIPIENT_HRP, Random::Secure.random_bytes(32))
    assert_raises(Age::Error) { Age::P256TagRecipient.new(short) }
  end

  it "rejects a recipient that is not a valid curve point" do
    # x = 1 is not on P-256 (1 - 3 + b is not a quadratic residue mod p), so
    # the point decompression inside the constructor must reject it.
    bytes = Bytes.new(33)
    bytes[0] = 0x02_u8
    bytes[32] = 0x01_u8
    invalid = Age::Bech32.encode(Age::P256TAG_RECIPIENT_HRP, bytes)
    assert_raises(Age::Error) { Age::P256TagRecipient.new(invalid) }
  end

  it "rejects a truncated or malformed recipient string" do
    assert_raises(Age::Error) { Age::P256TagRecipient.new(P256TAG_EXAMPLE_RECIPIENT[0, 40]) }
    assert_raises(Age::Error) { Age::P256TagRecipient.new("") }
    corrupted = P256TAG_EXAMPLE_RECIPIENT[0, P256TAG_EXAMPLE_RECIPIENT.size - 1] + "q"
    assert_raises(Age::Error) { Age::P256TagRecipient.new(corrupted) }
    assert_raises(Age::Error) { Age::P256TagRecipient.new(P256TAG_EXAMPLE_RECIPIENT.upcase) }
  end

  it "rejects a file key that is not 16 bytes" do
    _identity, recipient = p256tag_keypair

    assert_raises(ArgumentError) { recipient.wrap(Bytes.new(15)) }
  end

  it "wraps a file key into the three-argument stanza" do
    _identity, recipient = p256tag_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    stanza = recipient.wrap(file_key)

    assert_equal "p256tag", stanza.type
    assert_equal 2, stanza.args.size
    assert_equal 4, Age::Format.b64_decode(stanza.args[0]).size
    assert_equal 65, Age::Format.b64_decode(stanza.args[1]).size
    assert_equal 32, stanza.body.size

    # The tag is HKDF-Extract-SHA-256(enc || SHA-256(recipient)[0, 4],
    # salt = "age-encryption.org/p256tag")[0, 4], over the compressed point.
    enc = Age::Format.b64_decode(stanza.args[1])
    compressed = Age::Bech32.decode(recipient.public_key.value)[1]
    assert_equal Age::P256TagRecipient.tag(enc, compressed).hexstring,
      Age::Format.b64_decode(stanza.args[0]).hexstring
  end
end

describe Age::P256TagIdentity do
  it "derives the recipient from the identity" do
    identity, recipient = p256tag_keypair
    assert_equal recipient.public_key.value, identity.public_key.value
  end

  it "round trips a file key" do
    identity, recipient = p256tag_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    recovered = identity.unwrap([recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end

  it "rejects an identity with the wrong HRP" do
    keypair = Age.keygen
    assert_raises(Age::Error) { Age::P256TagIdentity.new(keypair.secret_key.value) }
  end

  it "rejects an identity with the wrong payload length" do
    assert_raises(Age::Error) do
      Age::P256TagIdentity.new(Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, Random::Secure.random_bytes(31)).upcase)
    end
  end

  it "rejects a lowercase identity" do
    good = Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, Random::Secure.random_bytes(32)).upcase
    assert_raises(Age::Error) { Age::P256TagIdentity.new(good.downcase) }
  end

  it "rejects an identity with a corrupted checksum" do
    _identity, _recipient = p256tag_keypair
    good = Age::Bech32.encode(Age::P256TAG_IDENTITY_HRP, Random::Secure.random_bytes(32)).upcase
    bad = good[0, good.size - 1] + (good[-1] == 'Q' ? 'P' : 'Q')
    assert_raises(Age::Error) { Age::P256TagIdentity.new(bad) }
  end

  it "returns nil for a stanza addressed to another key" do
    # Two identities: the stanza carries the first one's tag, so the second
    # must skip it without touching the AEAD.
    _first_identity, first_recipient = p256tag_keypair
    second_identity, _second_recipient = p256tag_keypair
    stanza = first_recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_nil second_identity.unwrap([stanza])
  end

  it "skips stanzas of other types" do
    identity, _recipient = p256tag_keypair
    foreign = Age::Format::Stanza.new("X25519", ["AAAA"], Bytes.new(32))
    assert_nil identity.unwrap([foreign])
  end

  it "rejects a stanza with the wrong argument count" do
    identity, recipient = p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_raises(Age::Error) { identity.unwrap([Age::Format::Stanza.new("p256tag", stanza.args[0, 1], stanza.body)]) }
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("p256tag", stanza.args + ["AAAA"], stanza.body)])
    end
  end

  it "rejects a stanza whose tag is not four bytes" do
    identity, recipient = p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    args = [Age::Format.b64_encode(Bytes.new(3)), stanza.args[1]]
    assert_raises(Age::Error) { identity.unwrap([Age::Format::Stanza.new("p256tag", args, stanza.body)]) }
  end

  it "rejects a stanza whose encapsulated key is not 65 bytes" do
    identity, recipient = p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    args = [stanza.args[0], Age::Format.b64_encode(Bytes.new(64))]
    assert_raises(Age::Error) { identity.unwrap([Age::Format::Stanza.new("p256tag", args, stanza.body)]) }
  end

  it "rejects a stanza whose body is not 32 bytes" do
    identity, recipient = p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("p256tag", stanza.args, Bytes.new(31))])
    end
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("p256tag", stanza.args, Bytes.new(33))])
    end
  end

  it "rejects non-canonical base64 in a stanza argument" do
    identity, recipient = p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    # Base64 with padding is not canonical for age stanza arguments.
    padded = stanza.args[1] + "="
    assert_raises(Age::Error) do
      identity.unwrap([Age::Format::Stanza.new("p256tag", [stanza.args[0], padded], stanza.body)])
    end
  end

  it "returns nil when the tag matches but the AEAD fails" do
    identity, recipient = p256tag_keypair
    stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    corrupted_body = stanza.body.dup
    corrupted_body[0] ^= 0x01_u8
    assert_nil identity.unwrap([Age::Format::Stanza.new("p256tag", stanza.args, corrupted_body)])
  end
end

describe "p256tag headers" do
  it "encrypts and decrypts through the public API" do
    identity, recipient = p256tag_keypair
    plaintext = "p256tag round trip: 0123456789\n"
    ciphertext = Age.encrypt(plaintext, [recipient] of Age::Recipient)
    assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
  end

  it "decrypts a mixed-recipient header" do
    keypair = Age.keygen
    identity, recipient = p256tag_keypair
    recipients = [] of Age::Recipient
    recipients << Age::X25519Recipient.new(keypair.public_key)
    recipients << recipient

    ciphertext = Age.encrypt("mixed header", recipients)
    assert_equal "mixed header", Age.decrypt_string(ciphertext, keypair)
    assert_equal "mixed header", Age.decrypt_string(ciphertext, identity)
  end

  it "raises Age::Error for a truncated file" do
    identity, recipient = p256tag_keypair
    ciphertext = Age.encrypt("truncated", [recipient] of Age::Recipient)
    assert_raises(Age::Error) { Age.decrypt(ciphertext[0, ciphertext.size - 5], identity) }
    assert_raises(Age::Error) { Age.decrypt(Bytes.new(0), identity) }
  end
end

describe "p256tag age CLI interop" do
  # There is no shard-to-CLI test: the CLI cannot read this shard's
  # AGE-SECRET-KEY-TAG-1 identity encoding (the spec leaves p256tag identities
  # to plugins), so only the CLI-to-shard direction can be checked here.
  it "decrypts a stanza the age CLI writes" do
    cli = p256tag_cli
    skip_cli "age CLI not installed" unless cli

    identity, recipient = p256tag_keypair
    unless p256tag_cli_supports?(recipient.public_key.value)
      skip "age CLI does not write v1 p256tag stanzas"
    end

    plaintext = Random::Secure.random_bytes(777)
    captured = IO::Memory.new
    status = Process.run(cli, args: ["-e", "-r", recipient.public_key.value],
      input: IO::Memory.new(plaintext), output: captured, error: Process::Redirect::Close)
    assert status.success?, "age failed to encrypt to the p256tag recipient"
    assert_equal plaintext.hexstring, Age.decrypt(captured.to_slice, identity).hexstring
  end
end

describe "p256tag decapsulation versus AEAD failures" do
  it "raises when the tag matches but the encapsulated key is off the curve" do
    identity, recipient = p256tag_keypair
    good = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    enc = Age::Format.b64_decode(good.args[1])
    enc[enc.size - 1] ^= 0x01_u8
    _, compressed = Age::Bech32.decode(recipient.public_key.value)
    tag = Age::P256TagRecipient.tag(enc, compressed)
    stanza = Age::Format::Stanza.new("p256tag", [Age::Format.b64_encode(tag), Age::Format.b64_encode(enc)], good.body)
    assert_raises(Age::Error) { identity.unwrap([stanza]) }
  end

  it "skips a tagged stanza with a corrupted body and uses a later valid one" do
    identity, recipient = p256tag_keypair
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
    bad = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
    bad_body = bad.body.dup
    bad_body[0] ^= 0x01_u8
    corrupted = Age::Format::Stanza.new("p256tag", bad.args, bad_body)
    recovered = identity.unwrap([corrupted, recipient.wrap(file_key)])
    flunk "unwrap returned nil" unless recovered
    assert_equal file_key.hexstring, recovered.hexstring
  end
end
