require "./support/minitest_helper"
require "../src/age/recipients"

RECIPIENT_TESTDATA = File.join(__DIR__, "testdata")

GO_TEST_PLAINTEXT    = "test plaintext for interop verification"
MULTI_TEST_PLAINTEXT = "crystal writer interop fixture: 0123456789\n"

private def fixture_identity(name : String) : Age::X25519Identity
  key_data = File.read(File.join(RECIPIENT_TESTDATA, name))
  key_line = key_data.lines.find(&.starts_with?("AGE-SECRET-KEY-")) || raise "#{name} has no AGE-SECRET-KEY- line"
  Age::X25519Identity.new(Age::SecretKey.new(key_line.strip))
end

# Decrypts a recorded age file the way a decryptor has to: parse the header,
# unwrap the file key through the identity, check the header MAC, then decrypt
# the payload. Age.decrypt is deliberately not involved.
private def decrypt_fixture(ciphertext : String, identity : Age::X25519Identity) : String
  io = IO::Memory.new(File.read(File.join(RECIPIENT_TESTDATA, ciphertext)).to_slice)
  stanzas, mac, header_for_mac = Age::Format.read_header(io)

  file_key = identity.unwrap(stanzas) || raise "#{ciphertext} has no stanza for this identity"
  hmac_key = Age::HKDF.sha256(file_key, Bytes.empty, "header".to_slice, 32)
  expected_mac = Age::HMAC.digest(hmac_key, header_for_mac.to_slice)
  raise "header MAC mismatch for #{ciphertext}" unless Age::ConstantTime.eq(mac, expected_mac)

  plaintext = IO::Memory.new
  Age::Stream.decrypt(file_key, IO::Memory.new(io.gets_to_end.to_slice), plaintext)
  String.new(plaintext.to_slice)
end

# A recipient that needs two stanzas for one file key, the way an age plugin
# whose state machine answers with more than one stanza does.
class TwoStanzaRecipient < Age::Recipient
  def wrap(file_key : Bytes) : Age::Format::Stanza
    wrap_all(file_key).first
  end

  def wrap_all(file_key : Bytes) : Array(Age::Format::Stanza)
    [
      Age::Format::Stanza.new("two-a", ["1"], Bytes.new(32, 1_u8)),
      Age::Format::Stanza.new("two-b", ["2"], Bytes.new(32, 2_u8)),
    ]
  end
end

describe Age::X25519Recipient do
  describe "#initialize" do
    it "rejects a key that is valid bech32 under the wrong HRP" do
      wrong_hrp = Age::PublicKey.new(Age::Bech32.encode("age1", Bytes.new(32, 7_u8)))

      assert_raises_message(Age::Error, "Invalid recipient key HRP") { Age::X25519Recipient.new(wrong_hrp) }
    end

    it "rejects a payload that is not 32 bytes" do
      short = Age::PublicKey.new(Age::Bech32.encode("age", Bytes.new(31, 7_u8)))

      assert_raises_message(Age::Error, "Invalid recipient public key length") { Age::X25519Recipient.new(short) }
    end
  end

  describe "#wrap" do
    it "produces a single-argument X25519 stanza with a 32-byte body" do
      recipient = Age::X25519Recipient.new(Age.keygen.public_key)
      stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      assert_equal "X25519", stanza.type
      assert_equal 1, stanza.args.size
      assert_equal 32, Age::Format.b64_decode(stanza.args[0]).size
      assert_equal Age::FILE_KEY_SIZE + Age::ChaCha20Poly1305::TAG_SIZE, stanza.body.size
    end

    it "rejects a file key that is not 16 bytes" do
      recipient = Age::X25519Recipient.new(Age.keygen.public_key)

      assert_raises(ArgumentError) { recipient.wrap(Bytes.new(32)) }
    end

    it "uses a fresh ephemeral key for every wrap" do
      recipient = Age::X25519Recipient.new(Age.keygen.public_key)
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)

      first = recipient.wrap(file_key)
      second = recipient.wrap(file_key)

      refute_equal first.args[0], second.args[0]
      refute_equal first.body.hexstring, second.body.hexstring
    end
  end

  describe "#scrypt?" do
    it "is false, so the caller knows this stanza may share a header" do
      refute Age::X25519Recipient.new(Age.keygen.public_key).scrypt?
    end
  end
end

describe Age::X25519Identity do
  describe "#unwrap" do
    it "recovers the file key from a stanza addressed to it" do
      keypair = Age.keygen
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      stanza = Age::X25519Recipient.new(keypair.public_key).wrap(file_key)

      unwrapped = Age::X25519Identity.new(keypair.secret_key).unwrap([stanza])
      flunk "identity did not unwrap its own stanza" if unwrapped.nil?

      assert_equal file_key.hexstring, unwrapped.hexstring
    end

    it "recovers the file key from an identity built on a keypair" do
      keypair = Age.keygen
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      stanza = Age::X25519Recipient.new(keypair.public_key).wrap(file_key)

      identity = Age::X25519Identity.new(keypair)
      unwrapped = identity.unwrap([stanza])
      flunk "identity built on a keypair did not unwrap its own stanza" if unwrapped.nil?

      assert_equal keypair.public_key.value, identity.public_key.value
      assert_equal file_key.hexstring, unwrapped.hexstring
    end

    it "derives the public key from the secret key alone" do
      keypair = Age.keygen

      assert_equal keypair.public_key.value, Age::X25519Identity.new(keypair.secret_key).public_key.value
    end

    it "returns nil when the stanza belongs to another identity" do
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      stanza = Age::X25519Recipient.new(Age.keygen.public_key).wrap(file_key)
      stranger = Age::X25519Identity.new(Age.keygen.secret_key)

      assert_nil stranger.unwrap([stanza])
    end

    it "skips stanzas of other types" do
      identity = Age::X25519Identity.new(Age.keygen.secret_key)
      ssh_stanza = Age::Format::Stanza.new("ssh-ed25519", ["AAAA", "AAAA"], Bytes.new(32))

      assert_nil identity.unwrap([ssh_stanza])
      assert_nil identity.unwrap([] of Age::Format::Stanza)
    end

    it "treats a low-order ephemeral share as a hard error, not a wrong recipient" do
      keypair = Age.keygen
      identity = Age::X25519Identity.new(keypair.secret_key)
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      good = Age::X25519Recipient.new(keypair.public_key).wrap(file_key)
      bad = Age::Format::Stanza.new("X25519", [Age::Format.b64_encode(Bytes.new(32))], good.body)

      assert_raises(Age::LowOrderError) { identity.unwrap([bad, good]) }

      io = IO::Memory.new
      io.write(Age::Format.write_header([bad, good], file_key).to_slice)
      Age::Stream.encrypt(file_key, IO::Memory.new("hostile"), io)
      assert_raises(Age::Error) { Age.decrypt_string(io.to_slice, keypair) }
    end

    it "still skips a well-formed stanza for another key ahead of a valid one" do
      keypair = Age.keygen
      identity = Age::X25519Identity.new(keypair.secret_key)
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      other = Age::X25519Recipient.new(Age.keygen.public_key).wrap(file_key)
      good = Age::X25519Recipient.new(keypair.public_key).wrap(file_key)

      unwrapped = identity.unwrap([other, good])
      flunk "valid stanza after a stranger's was not found" if unwrapped.nil?
      assert_equal file_key.hexstring, unwrapped.hexstring
    end

    it "raises when an X25519 stanza has the wrong number of arguments" do
      keypair = Age.keygen
      identity = Age::X25519Identity.new(keypair.secret_key)
      stanza = Age::X25519Recipient.new(keypair.public_key).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      bad = Age::Format::Stanza.new("X25519", [stanza.args[0], "extra"], stanza.body)
      assert_raises_message(Age::Error, "exactly one argument") { identity.unwrap([bad]) }
    end

    it "raises when the ephemeral key is not 32 bytes" do
      identity = Age::X25519Identity.new(Age.keygen.secret_key)
      bad = Age::Format::Stanza.new("X25519", [Age::Format.b64_encode(Bytes.new(31))], Bytes.new(32))

      assert_raises_message(Age::Error, "ephemeral key must be 32 bytes") { identity.unwrap([bad]) }
    end

    it "raises when the stanza body is not 32 bytes" do
      identity = Age::X25519Identity.new(Age.keygen.secret_key)
      bad = Age::Format::Stanza.new("X25519", [Age::Format.b64_encode(Bytes.new(32))], Bytes.new(16))

      assert_raises_message(Age::Error, "body must be 32 bytes") { identity.unwrap([bad]) }
    end

    it "raises when the stanza argument is not valid base64" do
      identity = Age::X25519Identity.new(Age.keygen.secret_key)
      bad = Age::Format::Stanza.new("X25519", ["not base64!"], Bytes.new(32))

      assert_raises(Age::Error) { identity.unwrap([bad]) }
    end
  end
end

describe Age::ScryptRecipient do
  describe "#wrap" do
    it "produces an scrypt stanza with a 16-byte salt and the work factor" do
      recipient = Age::ScryptRecipient.new("passphrase", 10)
      stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      assert_equal "scrypt", stanza.type
      assert_equal 2, stanza.args.size
      assert_equal Age::Scrypt::SALT_SIZE, Age::Format.b64_decode(stanza.args[0]).size
      assert_equal "10", stanza.args[1]
      assert_equal Age::FILE_KEY_SIZE + Age::ChaCha20Poly1305::TAG_SIZE, stanza.body.size
    end

    it "salts every wrap with fresh randomness" do
      recipient = Age::ScryptRecipient.new("passphrase", 8)
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)

      refute_equal recipient.wrap(file_key).args[0], recipient.wrap(file_key).args[0]
    end

    it "rejects a file key that is not 16 bytes" do
      assert_raises(ArgumentError) { Age::ScryptRecipient.new("passphrase", 8).wrap(Bytes.new(1)) }
    end
  end

  describe "#initialize" do
    it "rejects a work factor below 1" do
      assert_raises(ArgumentError) { Age::ScryptRecipient.new("passphrase", 0) }
    end
  end

  describe "#scrypt?" do
    it "is true, so the caller can keep the stanza alone in the header" do
      assert Age::ScryptRecipient.new("passphrase", 8).scrypt?
    end
  end
end

describe Age::ScryptIdentity do
  describe "#unwrap" do
    it "recovers the file key from the passphrase stanza" do
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      stanza = Age::ScryptRecipient.new("correct horse", 10).wrap(file_key)

      unwrapped = Age::ScryptIdentity.new("correct horse").unwrap([stanza])
      flunk "identity did not unwrap its own stanza" if unwrapped.nil?

      assert_equal file_key.hexstring, unwrapped.hexstring
    end

    it "raises when the passphrase is wrong" do
      stanza = Age::ScryptRecipient.new("correct horse", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      assert_raises(Age::Error) { Age::ScryptIdentity.new("wrong horse").unwrap([stanza]) }
    end

    it "accepts a work factor up to the configured maximum and rejects above it" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      refute_nil Age::ScryptIdentity.new("passphrase", max_log_n: 10).unwrap([stanza])
      assert_raises_message(Age::Error, "scrypt work factor too large") do
        Age::ScryptIdentity.new("passphrase", max_log_n: 9).unwrap([stanza])
      end
    end

    it "rejects work factors above the default cap with Age::Error before running scrypt" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      salt = stanza.args[0]

      assert_equal 22, Age::ScryptIdentity::DEFAULT_MAX_LOG_N
      [23, 31, 1000].each do |log_n|
        hostile = Age::Format::Stanza.new("scrypt", [salt, log_n.to_s], stanza.body)
        assert_raises_message(Age::Error, "scrypt work factor too large") do
          Age::ScryptIdentity.new("passphrase").unwrap([hostile])
        end
      end
    end

    it "rejects a max_log_n above what scrypt can represent at construction" do
      assert_raises(ArgumentError) { Age::ScryptIdentity.new("passphrase", max_log_n: 31) }
      assert_raises(ArgumentError) { Age::ScryptIdentity.new("passphrase", max_log_n: 0) }
    end

    it "raises Age::Error for a hostile work factor at the default cap" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      hostile = Age::Format::Stanza.new("scrypt", [stanza.args[0], "31"], stanza.body)

      assert_raises(Age::Error) { Age::ScryptIdentity.new("passphrase").unwrap([hostile]) }
    end

    it "accepts the largest max_log_n and rejects a hostile 31 with Age::Error" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      hostile = Age::Format::Stanza.new("scrypt", [stanza.args[0], "31"], stanza.body)

      assert_raises(Age::Error) { Age::ScryptIdentity.new("passphrase", max_log_n: 30).unwrap([hostile]) }
    end

    it "rejects a recipient log_n above what scrypt can represent at construction" do
      assert_raises(ArgumentError) { Age::ScryptRecipient.new("passphrase", 31) }
      assert_raises(ArgumentError) { Age::ScryptRecipient.new("passphrase", 0) }
    end

    it "returns nil when the header has no scrypt stanza" do
      identity = Age::ScryptIdentity.new("passphrase")
      x25519_stanza = Age::X25519Recipient.new(Age.keygen.public_key).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      assert_nil identity.unwrap([] of Age::Format::Stanza)
      assert_nil identity.unwrap([x25519_stanza])
    end

    it "rejects an scrypt stanza that shares the header with another stanza" do
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      scrypt_stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(file_key)
      x25519_stanza = Age::X25519Recipient.new(Age.keygen.public_key).wrap(file_key)

      assert_raises_message(Age::Error, "only stanza") do
        Age::ScryptIdentity.new("passphrase").unwrap([scrypt_stanza, x25519_stanza])
      end
    end

    it "raises on a stanza with the wrong number of arguments" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      bad = Age::Format::Stanza.new("scrypt", [stanza.args[0]], stanza.body)

      assert_raises_message(Age::Error, "two arguments") { Age::ScryptIdentity.new("passphrase").unwrap([bad]) }
    end

    it "raises on a work factor that is not a number" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      bad = Age::Format::Stanza.new("scrypt", [stanza.args[0], "eight"], stanza.body)

      assert_raises_message(Age::Error, "invalid scrypt work factor") do
        Age::ScryptIdentity.new("passphrase").unwrap([bad])
      end
    end

    it "raises on a work factor below 1" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      bad = Age::Format::Stanza.new("scrypt", [stanza.args[0], "0"], stanza.body)

      assert_raises_message(Age::Error, "invalid scrypt work factor") do
        Age::ScryptIdentity.new("passphrase").unwrap([bad])
      end
    end

    it "raises on a salt that is not valid base64" do
      bad = Age::Format::Stanza.new("scrypt", ["!!!!", "10"], Bytes.new(32))

      assert_raises(Age::Error) { Age::ScryptIdentity.new("passphrase").unwrap([bad]) }
    end

    it "rejects a maximum work factor below 1" do
      assert_raises(ArgumentError) { Age::ScryptIdentity.new("passphrase", max_log_n: 0) }
    end

    it "raises on a salt that is not 16 bytes" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      bad = Age::Format::Stanza.new("scrypt", [Age::Format.b64_encode(Bytes.new(15)), "10"], stanza.body)

      assert_raises_message(Age::Error, "salt must be 16 bytes") { Age::ScryptIdentity.new("passphrase").unwrap([bad]) }
    end

    it "raises on a body that is not 32 bytes" do
      stanza = Age::ScryptRecipient.new("passphrase", 10).wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))
      bad = Age::Format::Stanza.new("scrypt", [stanza.args[0], "10"], Bytes.new(31))

      assert_raises_message(Age::Error, "body must be 32 bytes") { Age::ScryptIdentity.new("passphrase").unwrap([bad]) }
    end
  end
end

describe Age::StanzaRecipient do
  describe "#wrap" do
    it "returns exactly the stanza it was constructed with" do
      body = Bytes.new(32, 9_u8)
      recipient = Age::StanzaRecipient.new("plugin@example.com", ["deadbeef"], body)

      stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      assert_equal "plugin@example.com", stanza.type
      assert_equal ["deadbeef"], stanza.args
      assert_equal body.hexstring, stanza.body.hexstring
    end

    it "is not a passphrase recipient" do
      refute Age::StanzaRecipient.new("plugin@example.com", [] of String, Bytes.new(32)).scrypt?
    end

    it "rejects a file key that is not 16 bytes" do
      recipient = Age::StanzaRecipient.new("plugin@example.com", [] of String, Bytes.new(32))

      assert_raises(ArgumentError) { recipient.wrap(Bytes.new(4)) }
    end
  end

  describe "#postquantum?" do
    it "defaults to false and honours the constructor flag" do
      plain = Age::StanzaRecipient.new("plugin-pq", ["deadbeef"], Bytes.new(32))
      flagged = Age::StanzaRecipient.new("plugin-pq", ["deadbeef"], Bytes.new(32), postquantum: true)

      refute plain.postquantum?
      assert flagged.postquantum?
    end

    it "reflects only the flag, not the stanza type" do
      refute Age::StanzaRecipient.new("mlkem768x25519", [] of String, Bytes.new(32)).postquantum?
    end
  end
end

describe "multi-stanza recipients" do
  it "writes every stanza a recipient returns" do
    sealed = Age.encrypt("two stanzas", [TwoStanzaRecipient.new] of Age::Recipient)
    stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))

    assert_equal ["two-a", "two-b"], stanzas.map(&.type)
    assert_equal ["1"], stanzas[0].args
    assert_equal ["2"], stanzas[1].args
  end

  it "defaults wrap_all to the single stanza wrap returns" do
    recipient = Age::X25519Recipient.new(Age.keygen.public_key)
    file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)

    assert_equal 1, recipient.wrap_all(file_key).size
    assert_equal Age::X25519_STANZA_TYPE, recipient.wrap_all(file_key).first.type
  end
end

describe "X25519 identity against recorded age files" do
  it "decrypts the file written by the Go age CLI" do
    assert_equal GO_TEST_PLAINTEXT, decrypt_fixture("go_test.age", fixture_identity("go_test.key"))
  end

  it "skips the stanza of the other recipient in a multi-recipient file" do
    assert_equal MULTI_TEST_PLAINTEXT, decrypt_fixture("multi_test.age", fixture_identity("multi_test.key"))
  end

  it "returns nil for a file addressed to another identity" do
    io = IO::Memory.new(File.read(File.join(RECIPIENT_TESTDATA, "go_test.age")).to_slice)
    stanzas, _, _ = Age::Format.read_header(io)

    assert_nil fixture_identity("crystal_test.key").unwrap(stanzas)
  end
end
