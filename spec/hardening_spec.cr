require "./support/minitest_helper"

# Regressions for the 0.9.0 security review. Each group is one way a hostile
# file, key, plugin or an easy calling mistake got further than it should have.

# An identity that claims a fixed file key, standing in for any Identity whose
# stanza type does not pin the key size (ssh-rsa and ssh-ed25519 do not).
private class FixedKeyIdentity < Age::Identity
  def initialize(@file_key : Bytes)
  end

  def unwrap(stanzas : Array(Age::Format::Stanza)) : Bytes?
    @file_key.dup
  end
end

private def file_with_key(file_key : Bytes) : Bytes
  output = IO::Memory.new
  output << Age::Format.write_header([Age::Format::Stanza.new("x", [] of String, Bytes.new(0))], file_key)
  Age::Stream.encrypt(file_key, IO::Memory.new("hi"), output)
  output.to_slice
end

# Runs the block and returns the Age::Error message it must raise. Assertions do
# not exist at file scope, so a mismatch is a plain raise.
private def assert_age_error(pattern : Regex, & : ->) : String
  begin
    yield
  rescue error : Age::Error
    message = error.message || ""
    raise "expected #{pattern.inspect}, got #{message.inspect}" unless message.matches?(pattern)
    return message
  end
  raise "expected an Age::Error matching #{pattern.inspect}, nothing was raised"
end

# A body long enough that the line under test goes through the batched path.
private def armored_lines(keypair : Age::Keypair) : Array(String)
  String.new(Age.encrypt(Bytes.new(60_000) { |i| (i * 31).to_u8! }, keypair.public_key, armor: true)).lines
end

describe "armor alphabet" do
  it "rejects the URL-safe alphabet inside a full body line" do
    keypair = Age.keygen
    lines = armored_lines(keypair)
    index = (4...lines.size - 3).find { |i| lines[i][1..62].includes?('+') } || raise "no line with a '+'"
    line = lines[index]
    lines[index] = "#{line[0]}#{line[1..62].tr("+/", "-_")}#{line[63]}"
    assert_age_error(/invalid base64/) { Age.decrypt((lines.join('\n') + "\n").to_slice, keypair) }
  end

  it "rejects carriage returns hidden between base64 groups" do
    lines = armored_lines(Age.keygen)
    line = lines[10]
    lines[10] = "#{line[0, 8]}\r\r\r\r#{line[12..]}"
    assert_age_error(/unexpected newline character/) do
      Age::Armor::Reader.new(IO::Memory.new(lines.join('\n') + "\n")).getb_to_end
    end
  end

  it "rejects every byte outside the alphabet at every column" do
    valid = (('A'..'Z').to_a + ('a'..'z').to_a + ('0'..'9').to_a + ['+', '/']).map(&.ord)
    256.times do |byte|
      next if valid.includes?(byte) || byte == 0x0a
      {1, 30, 62}.each do |column|
        body = Bytes.new(64, 0x41_u8)
        body[column] = byte.to_u8
        text = IO::Memory.new
        text << Age::Armor::BEGIN_MARKER << '\n'
        text.write(body)
        text << '\n' << Age::Armor::END_MARKER << '\n'
        assert_raises(Age::Error) { Age::Armor::Reader.new(IO::Memory.new(text.to_slice)).getb_to_end }
      end
    end
  end

  it "keeps failing after a bad line instead of resuming behind it" do
    lines = armored_lines(Age.keygen)
    lines[3] = "!" * 64
    reader = Age::Armor::Reader.new(IO::Memory.new(lines.join('\n') + "\n"))
    buffer = Bytes.new(65_536)
    assert_raises(Age::Error) { loop { break if reader.read(buffer) == 0 } }
    assert_raises(Age::Error) { reader.read(buffer) }
    assert_raises(Age::Error) { reader.peek }
  end
end

describe "single encoding per file" do
  it "rejects signed and zero-padded scrypt work factors" do
    stanza = Age::ScryptRecipient.new("passphrase", 4).wrap(Bytes.new(Age::FILE_KEY_SIZE))
    identity = Age::ScryptIdentity.new("passphrase")
    {"+4", "04", "-4", "4_", "", "0x4", "99999999999999999999"}.each do |text|
      bad = Age::Format::Stanza.new("scrypt", [stanza.args[0], text], stanza.body)
      assert_age_error(/invalid scrypt work factor/) { identity.unwrap([bad]) }
    end
    assert_equal Bytes.new(Age::FILE_KEY_SIZE), identity.unwrap([stanza])
  end

  it "rejects an empty final chunk after a full one" do
    file_key = Bytes.new(16, 7_u8)
    sealed = Age::Stream.encrypt(file_key, Bytes.new(0))
    assert_equal 0, Age::Stream.decrypt(file_key, sealed).size

    # Same nonce, one full non-final chunk, then an empty final chunk.
    nonce = sealed[0, 16]
    key = Age::HKDF.sha256(file_key, nonce, "payload".to_slice, 32)
    first = Age::ChaCha20Poly1305.encrypt(key, Bytes.new(12), Bytes.new(65_536))
    last_nonce = Bytes.new(12)
    last_nonce[10] = 1_u8
    last_nonce[11] = 1_u8
    empty = Age::ChaCha20Poly1305.encrypt(key, last_nonce, Bytes.empty)
    assert_age_error(/last chunk is empty/) { Age::Stream.decrypt(file_key, nonce + first + empty) }
  end

  it "rejects a lower-case post-quantum identity" do
    secret = Age.keygen_pq.secret_key.value
    Age::MLKEM768X25519Identity.new(secret)
    assert_raises(Age::Error) { Age::MLKEM768X25519Identity.new(secret.downcase) }
  end

  it "rejects an overlength post-quantum secret key before decoding it" do
    huge = Age::SecretKey.new("AGE-SECRET-KEY-PQ-1" + "A" * 100_000)
    assert_age_error(/too long/) { huge.public_key }
    assert_age_error(/too long/) { Age.keypair_from_secret(huge.value) }
  end
end

describe "file key size" do
  it "accepts only 16-byte file keys from an identity" do
    key = Bytes.new(16, 1_u8)
    assert_equal "hi", Age.decrypt_string(file_with_key(key), FixedKeyIdentity.new(key))
    {0, 1, 15, 17, 32}.each do |size|
      key = Bytes.new(size, 1_u8)
      assert_age_error(/Invalid file key size/) { Age.decrypt(file_with_key(key), FixedKeyIdentity.new(key)) }
    end
  end
end

# Emits whatever stanzas it is given, like a third-party Recipient would.
private class CustomRecipient < Age::Recipient
  def initialize(@stanzas : Array(Age::Format::Stanza))
  end

  def wrap(file_key : Bytes) : Age::Format::Stanza
    @stanzas.first
  end

  def wrap_all(file_key : Bytes) : Array(Age::Format::Stanza)
    @stanzas
  end
end

describe "keys passed as passphrases" do
  it "refuses a string that is an age or SSH key" do
    keypair = Age.keygen
    ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake me@host"
    [
      keypair.public_key.value,
      keypair.public_key.value[0, 50],
      "  #{keypair.public_key.value}\n",
      "age1yubikey1q#{"a" * 50}",
      Age.keygen_pq.public_key.value,
      keypair.secret_key.value,
      "# created: today\n# public key: #{keypair.public_key}\n#{keypair.secret_key.value}\n",
      "AGE-PLUGIN-YUBIKEY-1QQQQ",
      ed25519,
      "ssh-rsa AAAAB3NzaC1yc2E",
      "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNz",
    ].each do |key|
      message = assert_age_error(/looks like an age or SSH key/) { Age.encrypt("data", key, log_n: 1) }
      refute message.includes?(key.strip)
      assert_age_error(/looks like an age or SSH key/) do
        Age.encrypt(IO::Memory.new("data"), IO::Memory.new, key, log_n: 1)
      end
    end
  end

  it "still accepts ordinary passphrases, including ones that start like a key" do
    ["age1", "age1234-my-password", "age1 is a file format that I like a great deal", "ssh-rsa is old",
     "correct horse battery staple", "age-old secrets", String.new(Bytes[0xff, 0xfe, 0x20, 0x41])].each do |passphrase|
      assert_equal "data", Age.decrypt_string(Age.encrypt("data", passphrase, log_n: 1), passphrase)
    end
  end

  it "lets an explicit ScryptRecipient use any non-empty string" do
    key = Age.keygen.public_key.value
    assert_equal "data", Age.decrypt_string(Age.encrypt("data", Age::ScryptRecipient.new(key, 1)), key)
  end

  it "refuses an empty passphrase in both directions" do
    sealed = Age.encrypt("data", "x", log_n: 1)
    assert_age_error(/can't be empty/) { Age.encrypt("data", "", log_n: 1) }
    assert_age_error(/can't be empty/) { Age::ScryptRecipient.new("") }
    assert_age_error(/can't be empty/) { Age.decrypt(sealed, "") }
  end
end

describe "header injection" do
  it "refuses stanza types and arguments the parser would not read back" do
    body = Bytes.new(32)
    ["", "a b", "a\nb", "a\n\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 1", "a\r", "\u00e9", "\0", "\e[2J"].each do |text|
      output = IO::Memory.new
      assert_age_error(/Invalid stanza/) do
        Age.encrypt(IO::Memory.new("x"), output, Age::StanzaRecipient.new("type", [text], body))
      end
      assert_age_error(/Invalid stanza/) do
        Age.encrypt(IO::Memory.new("x"), output, Age::StanzaRecipient.new(text, [] of String, body))
      end
      assert_equal 0, output.size
    end
  end

  it "refuses a recipient that produces no stanza" do
    recipients = [Age::X25519Recipient.new(Age.keygen.public_key), CustomRecipient.new([] of Age::Format::Stanza)]
    assert_age_error(/produced no recipient stanza/) { Age.encrypt("x", recipients) }
  end
end

describe "error text from hostile input" do
  it "carries no control characters and stays short" do
    keypair = Age.keygen
    [
      "\e]52;c;ZXZpbA==\a\n--- x\n",
      "age-encryption.org/v1\n\e[2J\n--- x\n",
      "#{"A" * 900_000}\n--- x\n",
      "#{"\u{1F600}" * 200_000}\n--- x\n",
    ].each do |file|
      message = assert_age_error(/./) { Age.decrypt(file.to_slice, keypair) }
      assert message.bytesize < 500
      refute message.each_char.any? { |char| char.ord < 0x20 || char.ord.in?(0x7f..0x9f) }
    end
  end

  it "caps a fragment in characters and marks the cut" do
    assert_equal "abc", Age::Plugin::MessageText.fragment("abc", 3)
    assert_equal "abc...", Age::Plugin::MessageText.fragment("abcd", 3)
    assert_equal "\u{1F600}" * 3 + "...", Age::Plugin::MessageText.fragment("\u{1F600}" * 100, 3)
    assert_equal "\uFFFD[2J", Age::Plugin::MessageText.fragment("\e[2J")
  end
end

describe "secrets at rest" do
  private SECRET_BYTE = 0xa7_u8

  it "refuses to use an HPKE context after wiping it" do
    context = Age::HPKE.key_schedule(Age::HPKE::P256Suite.suite_id, Bytes.new(32, 5_u8), "info".to_slice)
    sealed = context.seal(Bytes.empty, "data".to_slice)
    assert_equal 20, sealed.size
    context.wipe
    context.wipe
    assert_age_error(/wiped/) { context.seal(Bytes.empty, "data".to_slice) }
    assert_age_error(/wiped/) { context.open(Bytes.empty, sealed) }
    assert_age_error(/wiped/) { context.export("x".to_slice, 32) }
  end

  it "hides secrets when a context or key parameter is printed" do
    secret = Bytes.new(32, SECRET_BYTE)
    context = Age::HPKE::Context.new(Age::HPKE::P256Suite.suite_id, secret, Bytes.new(12, SECRET_BYTE), secret)
    crt = Age::RSA::CrtParameters.new(secret, secret, secret)
    {context, crt}.each do |value|
      {value.inspect, value.to_s, "#{value}", value.pretty_inspect}.each do |text|
        assert text.includes?("secret hidden")
        refute text.includes?(SECRET_BYTE.to_s)
      end
    end
  end

  it "does not let a caller change the shared HKDF salt" do
    assert Age::HKDF::ZERO_SALT.read_only?
  end

  it "compares secret keys by value" do
    one = Age.keygen.secret_key
    assert one == Age::SecretKey.new(one.value)
    refute one == Age.keygen.secret_key
    refute one == Age.keygen_pq.secret_key
    assert_equal one.hash, Age::SecretKey.new(one.value).hash
  end
end
