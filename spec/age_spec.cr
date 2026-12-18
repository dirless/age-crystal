require "./support/minitest_helper"

describe Age do
  describe ".keygen" do
    it "returns a keypair with correct key formats" do
      keypair = Age.keygen
      assert keypair.public_key.value.starts_with?("age1")
      assert keypair.secret_key.value.starts_with?("AGE-SECRET-KEY-1")
    end

    it "generates unique keypairs on each call" do
      keypairs = Array.new(5) { Age.keygen }
      public_keys = keypairs.map(&.public_key.value)
      secret_keys = keypairs.map(&.secret_key.value)
      assert_equal 5, public_keys.uniq.size
      assert_equal 5, secret_keys.uniq.size
    end
  end

  describe ".keygen_pq" do
    it "returns post-quantum key formats" do
      keypair = Age.keygen_pq
      assert keypair.public_key.value.starts_with?("age1pq1")
      assert keypair.secret_key.value.starts_with?("AGE-SECRET-KEY-PQ-1")
      assert keypair.secret_key.post_quantum?
      hrp, seed = Age::Bech32.decode(keypair.secret_key.value, nil)
      assert_equal "age-secret-key-pq-", hrp
      assert_equal 32, seed.size
    end

    it "derives the public key from the secret" do
      keypair = Age.keygen_pq
      identity = Age::MLKEM768X25519Identity.new(keypair.secret_key.value)
      assert_equal identity.public_key.value, keypair.public_key.value
      assert_equal keypair.public_key.value, keypair.secret_key.public_key.value
      assert_equal keypair.public_key.value, Age.keypair_from_secret(keypair.secret_key.value).public_key.value
    end

    it "generates unique keypairs on each call" do
      keypairs = Array.new(3) { Age.keygen_pq }
      secret_keys = keypairs.map(&.secret_key.value)
      public_keys = keypairs.map(&.public_key.value)
      assert_equal 3, secret_keys.uniq.size
      assert_equal 3, public_keys.uniq.size
    end

    it "round-trips through every public decrypt overload" do
      keypair = Age.keygen_pq
      sealed = Age.encrypt("post-quantum hello", keypair.public_key)
      assert_equal "post-quantum hello", Age.decrypt_string(sealed, keypair)
      assert_equal "post-quantum hello", Age.decrypt_string(sealed, keypair.secret_key)

      sink = IO::Memory.new
      Age.decrypt(IO::Memory.new(sealed), sink, keypair)
      assert_equal "post-quantum hello", sink.to_s
      sink = IO::Memory.new
      Age.decrypt(IO::Memory.new(sealed), sink, keypair.secret_key)
      assert_equal "post-quantum hello", sink.to_s
    end

    it "round-trips streaming and armored encryption to a public key" do
      keypair = Age.keygen_pq
      sealed = IO::Memory.new
      Age.encrypt(IO::Memory.new("streamed"), sealed, keypair.public_key, armor: true)
      assert_equal "streamed", Age.decrypt_string(sealed.to_slice, keypair)
    end

    it "does not decrypt with a different post-quantum key" do
      sealed = Age.encrypt("x", Age.keygen_pq.public_key)
      assert_raises(Age::Error) { Age.decrypt(sealed, Age.keygen_pq) }
    end

    it "does not leak the secret through to_s or inspect" do
      keypair = Age.keygen_pq
      refute keypair.to_s.includes?(keypair.secret_key.value)
      refute keypair.inspect.includes?(keypair.secret_key.value[-20..])
      refute keypair.secret_key.inspect.includes?(keypair.secret_key.value[-20..])
    end

    it "decrypts repeatedly with one keypair and its copies" do
      keypair = Age.keygen_pq
      copy = keypair
      rebuilt = Age::Keypair.new(keypair.public_key, keypair.secret_key)
      sealed = Age.encrypt("again", keypair.public_key)
      3.times { assert_equal "again", Age.decrypt_string(sealed, keypair) }
      assert_equal "again", Age.decrypt_string(sealed, copy)
      assert_equal "again", Age.decrypt_string(sealed, rebuilt)
      assert_equal "again", Age.decrypt_string(sealed, keypair.secret_key)
      sink = IO::Memory.new
      Age.decrypt(IO::Memory.new(sealed), sink, keypair)
      assert_equal "again", sink.to_s
    end

    it "shares one cached identity between copies of a keypair" do
      keypair = Age.keygen_pq
      copy = keypair
      assert keypair.identity.same?(keypair.identity)
      assert keypair.identity.same?(copy.identity)
      refute keypair.identity.same?(Age::Keypair.new(keypair.secret_key).identity)
    end

    it "builds a keypair from a post-quantum secret key and decrypts" do
      original = Age.keygen_pq
      pair = Age::Keypair.new(original.secret_key)
      assert_equal original.public_key.value, pair.public_key.value
      assert_equal "pq", Age.decrypt_string(Age.encrypt("pq", original.public_key), pair)
    end

    it "compares keypairs by their keys, not by the cache" do
      keypair = Age.keygen_pq
      other = Age::Keypair.new(keypair.public_key, keypair.secret_key)
      keypair.identity
      assert_equal keypair, other
      assert_equal keypair.hash, other.hash
      refute_equal keypair, Age.keygen_pq
    end

    it "still redacts a keypair whose identity has been cached" do
      keypair = Age.keygen_pq
      keypair.identity
      refute keypair.inspect.includes?(keypair.secret_key.value[-20..])
      refute keypair.to_s.includes?(keypair.secret_key.value[-20..])
    end

    it "refuses to mix a post-quantum key with a classical one" do
      pq = Age.keygen_pq.public_key
      classical = Age.keygen.public_key
      assert_raises(Age::Error) { Age.encrypt("mixed", [pq, classical]) }
      assert_raises(Age::Error) { Age.encrypt("mixed", [classical, pq]) }
    end

    it "rejects a malformed post-quantum secret on use" do
      assert_raises(Age::Error) { Age.keypair_from_secret("AGE-SECRET-KEY-PQ-1QQQQ") }
      keypair = Age.keygen_pq
      sealed = Age.encrypt("x", keypair.public_key)
      assert_raises(Age::Error) { Age.decrypt(sealed, Age::SecretKey.new("AGE-SECRET-KEY-PQ-1QQQQ")) }
    end

    it "rejects a malformed post-quantum public key on use" do
      assert_raises(Age::Error) { Age.encrypt("x", Age::PublicKey.new("age1pq1qqqq")) }
    end

    it "leaves classical keys alone" do
      keypair = Age.keygen
      refute keypair.secret_key.post_quantum?
      assert_equal "ok", Age.decrypt_string(Age.encrypt("ok", keypair.public_key), keypair)
    end
  end

  describe ".encrypt / .decrypt" do
    it "round-trips plaintext bytes" do
      keypair = Age.keygen
      plaintext = "hello from dirless 🦝".to_slice

      ciphertext = Age.encrypt(plaintext, keypair.public_key)
      refute_equal plaintext, ciphertext

      recovered = Age.decrypt(ciphertext, keypair.secret_key)
      assert_equal plaintext, recovered
    end

    it "round-trips a string via decrypt_string" do
      keypair = Age.keygen
      message = "envelope encryption is great"

      ciphertext = Age.encrypt(message, keypair.public_key)
      assert_equal message, Age.decrypt_string(ciphertext, keypair.secret_key)
    end

    it "round-trips empty data" do
      keypair = Age.keygen
      plaintext = Bytes.empty

      ciphertext = Age.encrypt(plaintext, keypair.public_key)
      recovered = Age.decrypt(ciphertext, keypair.secret_key)
      assert_equal plaintext, recovered
    end

    it "round-trips empty string via decrypt_string" do
      keypair = Age.keygen
      ciphertext = Age.encrypt("", keypair.public_key)
      assert_equal "", Age.decrypt_string(ciphertext, keypair.secret_key)
    end

    it "round-trips large data (1 MB)" do
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(1_048_576)

      ciphertext = Age.encrypt(plaintext, keypair.public_key)
      recovered = Age.decrypt(ciphertext, keypair.secret_key)
      assert_equal plaintext, recovered
    end

    it "round-trips binary data with null bytes and non-UTF8 content" do
      keypair = Age.keygen
      # Build a buffer with null bytes and bytes invalid in UTF-8
      plaintext = Bytes.new(256, &.to_u8)

      ciphertext = Age.encrypt(plaintext, keypair.public_key)
      recovered = Age.decrypt(ciphertext, keypair.secret_key)
      assert_equal plaintext, recovered
    end

    it "produces different ciphertexts for the same plaintext and key" do
      keypair = Age.keygen
      plaintext = "determinism check"

      ct1 = Age.encrypt(plaintext, keypair.public_key)
      ct2 = Age.encrypt(plaintext, keypair.public_key)
      refute_equal ct1, ct2

      # Both must still decrypt to the same plaintext
      assert_equal plaintext, Age.decrypt_string(ct1, keypair.secret_key)
      assert_equal plaintext, Age.decrypt_string(ct2, keypair.secret_key)
    end

    it "encrypt(String) and encrypt(Bytes) both produce decryptable output" do
      keypair = Age.keygen
      message = "test string vs bytes"

      ct_string = Age.encrypt(message, keypair.public_key)
      ct_bytes = Age.encrypt(message.to_slice, keypair.public_key)

      assert_equal message, Age.decrypt_string(ct_string, keypair.secret_key)
      assert_equal message, Age.decrypt_string(ct_bytes, keypair.secret_key)
    end

    it "raises on wrong key" do
      keypair = Age.keygen
      other = Age.keygen

      ciphertext = Age.encrypt("secret", keypair.public_key)

      assert_raises(Age::Error) do
        Age.decrypt(ciphertext, other.secret_key)
      end
    end

    it "raises on corrupted ciphertext" do
      keypair = Age.keygen
      ciphertext = Age.encrypt("important data", keypair.public_key)

      # Flip bits in the middle of the ciphertext
      corrupted = ciphertext.dup
      mid = corrupted.size // 2
      corrupted[mid] = corrupted[mid] ^ 0xFF_u8

      assert_raises(Age::Error) do
        Age.decrypt(corrupted, keypair.secret_key)
      end
    end

    it "accepts a single Recipient without wrapping it in an array" do
      keypair = Age.keygen
      sealed = Age.encrypt("one recipient", Age::X25519Recipient.new(keypair.public_key))

      assert_equal "one recipient", Age.decrypt_string(sealed, keypair)
    end

    it "writes every stanza a recipient returns" do
      recipient = Age::StanzaRecipient.new("two", ["a"], Bytes.new(32, 3_u8))
      sealed = Age.encrypt("one stanza", recipient)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))

      assert_equal ["two"], stanzas.map(&.type)
      assert_equal ["a"], stanzas.first.args
    end
  end

  describe "recipient validation" do
    it "rejects an empty recipient list" do
      assert_raises_message(Age::Error, "At least one recipient") do
        Age.encrypt("payload", [] of Age::Recipient)
      end
    end

    it "rejects two passphrase recipients" do
      recipients = [Age::ScryptRecipient.new("one", 8), Age::ScryptRecipient.new("two", 8)] of Age::Recipient

      assert_raises_message(Age::Error, "only recipient") do
        Age.encrypt("payload", recipients)
      end
    end

    it "rejects a passthrough scrypt stanza next to an X25519 recipient" do
      scrypt = Age::StanzaRecipient.new("scrypt", [Age::Format.b64_encode(Bytes.new(16)), "10"], Bytes.new(32))
      recipients = [scrypt, Age::X25519Recipient.new(Age.keygen.public_key)] of Age::Recipient

      assert_raises_message(Age::Error, "only stanza") do
        Age.encrypt("payload", recipients)
      end
    end

    it "rejects two passthrough scrypt stanzas" do
      scrypt = Age::StanzaRecipient.new("scrypt", [Age::Format.b64_encode(Bytes.new(16)), "10"], Bytes.new(32))

      assert_raises_message(Age::Error, "only stanza") do
        Age.encrypt("payload", [scrypt, scrypt] of Age::Recipient)
      end
    end

    it "allows a single passthrough scrypt stanza" do
      file_key = Bytes.new(Age::FILE_KEY_SIZE)
      wrapped = Age::ScryptRecipient.new("pass", 8).wrap(file_key)
      passthrough = Age::StanzaRecipient.new(wrapped.type, wrapped.args, wrapped.body)

      sealed = Age.encrypt("payload", passthrough)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))
      assert_equal ["scrypt"], stanzas.map(&.type)
    end

    it "rejects a passthrough post-quantum stanza next to an X25519 recipient" do
      %w[mlkem768x25519 mlkem768p256tagv2 mlkem768p256tag].each do |type|
        pq = Age::StanzaRecipient.new(type, ["AAAA"], Bytes.new(32))
        classical = Age::X25519Recipient.new(Age.keygen.public_key)

        assert_raises_message(Age::Error, "stanza cannot be mixed") do
          Age.encrypt("payload", [pq, classical] of Age::Recipient)
        end
        assert_raises_message(Age::Error, "stanza cannot be mixed") do
          Age.encrypt("payload", [classical, pq] of Age::Recipient)
        end
      end
    end

    it "rejects a flagged unknown stanza next to an X25519 recipient" do
      pq = Age::StanzaRecipient.new("plugin-pq", ["AAAA"], Bytes.new(32), postquantum: true)
      classical = Age::X25519Recipient.new(Age.keygen.public_key)

      assert_raises_message(Age::Error, "recipient cannot be mixed") do
        Age.encrypt("payload", [pq, classical] of Age::Recipient)
      end
      assert_raises_message(Age::Error, "recipient cannot be mixed") do
        Age.encrypt("payload", [classical, pq] of Age::Recipient)
      end
    end

    it "treats an unflagged unknown stanza type as classical" do
      mystery = Age::StanzaRecipient.new("plugin-classical", ["AAAA"], Bytes.new(32))
      classical = Age::X25519Recipient.new(Age.keygen.public_key)

      sealed = Age.encrypt("payload", [mystery, classical] of Age::Recipient)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))
      assert_equal ["plugin-classical", "X25519"], stanzas.map(&.type)
    end

    it "allows several post-quantum stanzas in one header" do
      pq_one = Age::StanzaRecipient.new("mlkem768x25519", ["AAAA"], Bytes.new(32))
      pq_two = Age::StanzaRecipient.new("mlkem768p256tagv2", ["AAAA"], Bytes.new(32))

      sealed = Age.encrypt("payload", [pq_one, pq_two] of Age::Recipient)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))
      assert_equal ["mlkem768x25519", "mlkem768p256tagv2"], stanzas.map(&.type)
    end
  end

  describe "header validation" do
    it "writes 1024 stanzas and refuses the 1025th" do
      stanza = Age::StanzaRecipient.new("x", [] of String, Bytes.new(32))
      at_cap = Array.new(Age::Format::MAX_STANZAS) { stanza.as(Age::Recipient) }
      over = Array.new(Age::Format::MAX_STANZAS + 1) { stanza.as(Age::Recipient) }

      sealed = Age.encrypt("payload", at_cap)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))
      assert_equal Age::Format::MAX_STANZAS, stanzas.size

      assert_raises_message(Age::Error, "stanzas") { Age.encrypt("payload", over) }
    end

    it "writes a stanza with 128 arguments and refuses 129" do
      body = Bytes.new(32)
      at_cap = Age::StanzaRecipient.new("x", Array.new(Age::Format::MAX_STANZA_ARGS, "a"), body)
      over = Age::StanzaRecipient.new("x", Array.new(Age::Format::MAX_STANZA_ARGS + 1, "a"), body)

      sealed = Age.encrypt("payload", at_cap)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))
      assert_equal Age::Format::MAX_STANZA_ARGS, stanzas.first.args.size

      assert_raises_message(Age::Error, "arguments") { Age.encrypt("payload", over) }
    end

    it "writes a header exactly at the size cap and refuses past it" do
      body = Bytes.new(48 * 16_130)
      probe = Age::Format::Stanza.new("x", [] of String, body)
      slack = Age::Format::MAX_HEADER_SIZE - Age::Format.write_header([probe], Bytes.new(Age::FILE_KEY_SIZE)).bytesize
      # One argument adds its characters plus a separating space to the stanza
      # line, so slack - 1 characters lands the header exactly on the cap and
      # one character more pushes it past.
      at_cap = Age::StanzaRecipient.new("x", ["a" * (slack - 1)], body)
      over = Age::StanzaRecipient.new("x", ["a" * slack], body)

      sealed = Age.encrypt("payload", at_cap)
      stanzas, _, _ = Age::Format.read_header(IO::Memory.new(sealed))
      assert_equal 1, stanzas.size

      assert_raises_message(Age::Error, "header") { Age.encrypt("payload", over) }
    end
  end

  describe "key validation" do
    it "rejects a bad public key" do
      assert_raises(Age::Error) do
        Age::PublicKey.new("notavalidkey")
      end
    end

    it "rejects a bad secret key" do
      assert_raises(Age::Error) do
        Age::SecretKey.new("notavalidkey")
      end
    end

    it "rejects a secret key with a wrong HRP in public_key and keypair_from_secret" do
      bad = Age::SecretKey.new(Age::Bech32.encode("age-secret-key-1x", Random::Secure.random_bytes(32)).upcase)
      assert_raises(Age::Error) { bad.public_key }
      assert_raises(Age::Error) { Age.keypair_from_secret(bad.value) }
    end

    it "rejects a post-quantum secret key with a wrong HRP in public_key" do
      bad = Age::SecretKey.new(Age::Bech32.encode("age-secret-key-pq-1x", Random::Secure.random_bytes(32)).upcase)
      assert_raises(Age::Error) { bad.public_key }
    end

    it "rejects an empty string as public key" do
      assert_raises(Age::Error) do
        Age::PublicKey.new("")
      end
    end

    it "rejects an empty string as secret key" do
      assert_raises(Age::Error) do
        Age::SecretKey.new("")
      end
    end

    it "rejects public key with only the prefix" do
      assert_raises(Age::Error) do
        # "age1" alone is not a valid key, so encryption should fail
        key = Age::PublicKey.new("age1")
        Age.encrypt("test", key)
      end
    end

    it "rejects secret key with only the prefix" do
      assert_raises(Age::Error) do
        # "AGE-SECRET-KEY-1" alone is not a valid key, so decryption should fail
        keypair = Age.keygen
        ct = Age.encrypt("test", keypair.public_key)
        key = Age::SecretKey.new("AGE-SECRET-KEY-1")
        Age.decrypt(ct, key)
      end
    end

    it "rejects a truncated public key" do
      keypair = Age.keygen
      truncated = keypair.public_key.value[0..10]
      assert_raises(Age::Error) do
        key = Age::PublicKey.new(truncated)
        Age.encrypt("test", key)
      end
    end

    it "rejects a public key with spaces" do
      keypair = Age.keygen
      spaced = keypair.public_key.value.insert(10, ' ')
      assert_raises(Age::Error) do
        key = Age::PublicKey.new(spaced)
        Age.encrypt("test", key)
      end
    end
  end
end

# Returns the byte offset of the first byte after the "--- " footer marker, or nil.
private def footer_mac_offset(data : Bytes) : Int32?
  i = 0
  while i + 4 < data.size
    if data[i] == 10_u8 && data[i + 1] == 45_u8 && data[i + 2] == 45_u8 && data[i + 3] == 45_u8 && data[i + 4] == 32_u8
      return i + 5
    end
    i += 1
  end
  nil
end

private def header_end_offset(data : Bytes) : Int32?
  offset = footer_mac_offset(data)
  return unless offset
  i = offset
  while i < data.size && data[i] != 10_u8
    i += 1
  end
  i < data.size ? i + 1 : nil
end

describe "key handling" do
  it "reconstructs a matching keypair from a secret key" do
    original = Age.keygen
    restored = Age.keypair_from_secret(original.secret_key.value)
    assert_equal original.public_key.value, restored.public_key.value
    assert_equal original.secret_key.value, restored.secret_key.value
  end

  it "exposes the public key of a secret key" do
    keypair = Age.keygen
    assert_equal keypair.public_key.value, keypair.secret_key.public_key.value
  end

  it "keeps X25519 keypairs value-equal and decryptable" do
    keypair = Age.keygen
    same = Age::Keypair.new(keypair.public_key, keypair.secret_key)
    assert_equal keypair, same
    assert_equal keypair.hash, same.hash
    refute_equal keypair, Age.keygen
    sealed = Age.encrypt("x", keypair.public_key)
    2.times { assert_equal "x", Age.decrypt_string(sealed, keypair) }
    assert_instance_of Age::X25519Identity, keypair.identity
  end

  it "builds a keypair from a secret key alone" do
    original = Age.keygen
    pair = Age::Keypair.new(original.secret_key)
    assert_equal original.public_key.value, pair.public_key.value
    assert_equal original.secret_key.value, pair.secret_key.value
  end

  it "rejects a secret key whose payload is not 32 bytes" do
    short = Age::SecretKey.new(Age::Bech32.encode("age-secret-key-", Bytes.new(31, 1_u8)).upcase)

    assert_raises_message(Age::Error, "Invalid identity key length") { short.public_key }
  end

  it "rejects keypair_from_secret on a malformed secret key" do
    assert_raises(Age::Error) { Age.keypair_from_secret("AGE-SECRET-KEY-1") }
    assert_raises(Age::Error) { Age.keypair_from_secret("not-a-key") }
  end

  it "rejects an identity whose bech32 checksum does not match" do
    keypair = Age.keygen
    ciphertext = Age.encrypt("secret", keypair.public_key)
    disguised = Age::SecretKey.new("AGE-SECRET-KEY-1" + keypair.public_key.value[4..])
    assert_raises(Age::Error) { Age.decrypt(ciphertext, disguised) }
  end

  it "decrypts with a keypair without re-deriving the public key" do
    keypair = Age.keygen
    ciphertext = Age.encrypt("pair path", keypair.public_key)
    assert_equal "pair path", Age.decrypt_string(ciphertext, keypair)
    assert_equal "pair path", Age.decrypt_string(ciphertext, keypair.secret_key)
  end

  it "never prints the secret key" do
    keypair = Age.keygen
    refute keypair.to_s.includes?(keypair.secret_key.value)
  end

  describe "secret key redaction" do
    it "redacts to_s, interpolation and inspect for x25519" do
      keypair = Age.keygen
      secret = keypair.secret_key
      [secret.to_s, "#{secret}", secret.inspect, keypair.to_s].each do |text|
        refute text.includes?(secret.value)
        refute text.includes?(secret.value[-10..])
      end
      assert secret.to_s.includes?("REDACTED")
    end

    it "redacts to_s, interpolation and inspect for post-quantum" do
      keypair = Age.keygen_pq
      secret = keypair.secret_key
      [secret.to_s, "#{secret}", secret.inspect, keypair.to_s].each do |text|
        refute text.includes?(secret.value)
        refute text.includes?(secret.value[-10..])
      end
      assert secret.to_s.includes?("REDACTED")
    end

    it "round-trips the value through keypair_from_secret for x25519" do
      keypair = Age.keygen
      recovered = Age.keypair_from_secret(keypair.secret_key.value)
      assert_equal keypair.public_key.value, recovered.public_key.value
      assert_equal keypair.secret_key.value, recovered.secret_key.value
    end

    it "round-trips the value through keypair_from_secret for post-quantum" do
      keypair = Age.keygen_pq
      recovered = Age.keypair_from_secret(keypair.secret_key.value)
      assert_equal keypair.public_key.value, recovered.public_key.value
      assert_equal keypair.secret_key.value, recovered.secret_key.value
    end

    it "keeps Keypair#to_s to the public key" do
      keypair = Age.keygen
      assert_equal "Age::Keypair(#{keypair.public_key.value})", keypair.to_s
    end

    it "does not print identity or passphrase secrets" do
      keypair = Age.keygen
      [Age::X25519Identity.new(keypair).inspect, Age::ScryptRecipient.new("hunter2hunter2").inspect,
       Age::ScryptIdentity.new("hunter2hunter2").to_s].each do |text|
        refute text.includes?("hunter2")
        refute text.includes?(keypair.secret_key.value[-10..])
      end
    end
  end
end

describe "streaming API" do
  it "round-trips through IO" do
    keypair = Age.keygen
    plaintext = Random::Secure.random_bytes(3 * 1024 * 1024 + 17)
    sealed = IO::Memory.new

    Age.encrypt(IO::Memory.new(plaintext), sealed, keypair.public_key)
    recovered = IO::Memory.new
    Age.decrypt(IO::Memory.new(sealed.to_slice), recovered, keypair.secret_key)

    assert_equal plaintext.hexstring, recovered.to_slice.hexstring
  end

  it "matches the buffered API output size" do
    keypair = Age.keygen
    plaintext = Random::Secure.random_bytes(70_000)
    buffered = Age.encrypt(plaintext, keypair.public_key)
    streamed = IO::Memory.new
    Age.encrypt(IO::Memory.new(plaintext), streamed, keypair.public_key)
    assert_equal buffered.size, streamed.size
  end

  it "round-trips an empty stream" do
    keypair = Age.keygen
    sealed = IO::Memory.new
    Age.encrypt(IO::Memory.new(Bytes.empty), sealed, keypair.public_key)
    recovered = IO::Memory.new
    Age.decrypt(IO::Memory.new(sealed.to_slice), recovered, keypair.secret_key)
    assert_equal 0, recovered.size
  end

  it "writes nothing for an unauthentic header" do
    keypair = Age.keygen
    ciphertext = Age.encrypt("payload", keypair.public_key).dup
    offset = footer_mac_offset(ciphertext)
    flunk "no footer found" unless offset
    ciphertext[offset] = ciphertext[offset] == 'A'.ord.to_u8 ? 'B'.ord.to_u8 : 'A'.ord.to_u8

    output = IO::Memory.new
    assert_raises(Age::Error) do
      Age.decrypt(IO::Memory.new(ciphertext), output, keypair.secret_key)
    end
    assert_equal 0, output.size
  end

  it "raises when the file has a header but no payload" do
    keypair = Age.keygen
    ciphertext = Age.encrypt("payload", keypair.public_key)
    stop = header_end_offset(ciphertext)
    flunk "no footer found" unless stop
    assert_raises(Age::Error) { Age.decrypt(ciphertext[0, stop], keypair.secret_key) }
  end

  it "streams to an array of public keys" do
    alice = Age.keygen
    bob = Age.keygen
    sealed = IO::Memory.new

    Age.encrypt(IO::Memory.new("shared"), sealed, [alice.public_key, bob.public_key])

    assert_equal "shared", Age.decrypt_string(sealed.to_slice, bob.secret_key)
  end

  it "streams to a single Recipient without an array" do
    keypair = Age.keygen
    sealed = IO::Memory.new

    Age.encrypt(IO::Memory.new("wrapped"), sealed, Age::X25519Recipient.new(keypair.public_key))

    assert_equal "wrapped", Age.decrypt_string(sealed.to_slice, keypair.secret_key)
  end
end
