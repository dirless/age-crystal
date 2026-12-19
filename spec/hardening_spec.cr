require "./support/minitest_helper"

# Regressions for the 1.0.0 security review. Each group is one way a hostile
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
