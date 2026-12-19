require "./support/minitest_helper"
# Only the specs need zlib (a few vectors are stored compressed). The shard
# itself never requires it.
require "compress/zlib"

# The C2SP age testkit (spec/testdata/age_testkit, see age_testkit.md): the
# adversarial file corpus every age implementation is expected to agree on. Go's
# testkit_test.go runs the same files.

private TESTKIT_DIR = File.join(__DIR__, "testdata", "age_testkit")

private class TestkitVector
  getter name : String
  getter expect = ""
  getter payload_hash : String?
  getter identities = [] of Age::Identity
  getter? armored = false
  getter file : Bytes

  def initialize(@name : String)
    raw = File.read(File.join(TESTKIT_DIR, @name)).to_slice
    position = 0
    compressed = false
    loop do
      newline = raw[position..].index(0x0a_u8) || raise "#{@name}: no payload"
      line = String.new(raw[position, newline])
      position += newline + 1
      break if line.empty?
      key, _, value = line.partition(": ")
      case key
      when "expect"     then @expect = value
      when "payload"    then @payload_hash = value
      when "identity"   then @identities << identity_from(value)
      when "passphrase" then @identities << Age::ScryptIdentity.new(value)
      when "armored"    then @armored = true
      when "compressed" then compressed = true
      when "file key", "comment"
        # Debugging aids.
      else
        raise "#{@name}: unknown header key #{key}"
      end
    end
    # A few header failures name no identity, because parsing must fail first.
    @identities << Age::X25519Identity.new(Age.keygen) if @identities.empty?
    @file = compressed ? inflate(raw[position..]) : raw[position..]
  end

  private def identity_from(value : String) : Age::Identity
    if value.starts_with?(Age::SecretKey::PQ_SECRET_KEY_PREFIX)
      Age::MLKEM768X25519Identity.new(value)
    else
      Age::X25519Identity.new(Age::SecretKey.new(value))
    end
  end

  private def inflate(data : Bytes) : Bytes
    Compress::Zlib::Reader.open(IO::Memory.new(data)) do |reader|
      output = IO::Memory.new
      IO.copy(reader, output)
      output.to_slice
    end
  end

  # Tries every identity the way the CLI does: a "no match" moves on to the next
  # one, anything else is final. Returns {error or nil, released plaintext}.
  def decrypt : {Age::Error?, Bytes}
    failure = nil
    released = Bytes.empty
    @identities.each do |identity|
      output = IO::Memory.new
      begin
        Age.decrypt(IO::Memory.new(@file), output, identity)
        return {nil, output.to_slice}
      rescue ex : Age::Error
        failure = ex
        released = output.to_slice
        break unless ex.message == identity.no_match_message
      end
    end
    {failure, released}
  end
end

private TESTKIT_NAMES = Dir.children(TESTKIT_DIR).sort!

private record TestkitResult, name : String, expect : String, payload_hash : String?,
  error : String?, released_size : Int32, released_hash : String

# Every vector decrypted once; some are several megabytes uncompressed.
private TESTKIT_RESULTS = TESTKIT_NAMES.map do |name|
  vector = TestkitVector.new(name)
  error, released = vector.decrypt
  TestkitResult.new(name, vector.expect, vector.payload_hash, error.try { |ex| ex.message || "" },
    released.size, Age::SHA256.digest(released).hexstring)
end

# Payload failures where Go releases one more chunk than this shard does. Go
# decrypts a full-size chunk first and only then looks for the end of the file;
# this shard reads one byte ahead, so it fails before releasing that chunk.
# Releasing less is the safe side of the difference.
private RELEASES_LESS = %w[
  armor_garbage_encoded stream_no_final_full stream_no_final_two_chunks_full
  stream_trailing_garbage_long stream_trailing_garbage_short stream_two_final_chunks
  stream_two_final_chunks_full stream_two_final_chunks_second
]

describe "C2SP age testkit" do
  it "has the whole corpus" do
    assert_equal 147, TESTKIT_NAMES.size
  end

  it "accepts exactly the files it must accept" do
    wrong = [] of String
    TESTKIT_RESULTS.each do |result|
      if result.expect == "success"
        wrong << "#{result.name}: expected success, got #{result.error}" if result.error
      else
        wrong << "#{result.name}: expected #{result.expect}, got success" unless result.error
      end
    end
    assert wrong.empty?, wrong.join('\n')
  end

  it "releases only authenticated plaintext" do
    wrong = [] of String
    TESTKIT_RESULTS.each do |result|
      case result.expect
      when "success", "payload failure"
        next if RELEASES_LESS.includes?(result.name)
        wrong << "#{result.name}: released plaintext does not match" unless result.released_hash == result.payload_hash
      when "armor failure"
        # Armor can fail after some payload was already authenticated.
      else
        wrong << "#{result.name}: released plaintext before the header was verified" unless result.released_size == 0
      end
    end
    assert wrong.empty?, wrong.join('\n')
  end

  it "reports the failure the vector is about" do
    wrong = [] of String
    TESTKIT_RESULTS.each do |result|
      next unless message = result.error
      mac = message == "Header MAC verification failed"
      wrong << "#{result.name}: expected #{result.expect}, got #{message}" if mac != (result.expect == "HMAC failure")
      payload = message.starts_with?("Decryption failed: stream") || message.starts_with?("Decryption failed: last chunk")
      wrong << "#{result.name}: expected #{result.expect}, got #{message}" if payload != (result.expect == "payload failure")
    end
    assert wrong.empty?, wrong.join('\n')
  end

  it "re-encodes every valid armored file identically" do
    TESTKIT_NAMES.each do |name|
      vector = TestkitVector.new(name)
      next if !vector.armored? || vector.expect == "armor failure" || vector.expect == "payload failure"
      binary = Age::Armor::Reader.new(IO::Memory.new(vector.file)).getb_to_end
      expected = String.new(vector.file).gsub("\r\n", "\n").strip + "\n"
      assert_equal expected, String.new(Age::Armor.encode(binary)), name
    end
  end
end
