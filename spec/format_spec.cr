require "./support/minitest_helper"

# Lazily yields `total` copies of one byte and counts what was read, so a test
# can bound consumption without allocating the stream.
class CountingIO < IO
  getter consumed = 0_i64

  def initialize(@total : Int64, @byte : UInt8 = 'a'.ord.to_u8)
  end

  def initialize(total : Int, @byte : UInt8 = 'a'.ord.to_u8)
    @total = total.to_i64
  end

  def read(slice : Bytes) : Int32
    n = {slice.size.to_i64, @total - @consumed}.min.to_i
    slice[0, n].fill(@byte)
    @consumed += n
    n
  end

  def write(slice : Bytes) : Nil
    raise "read only"
  end
end

describe Age::Format do
  it "writes a single stanza with a base64 body and a footer MAC" do
    body = Bytes.new(32, 0xaa_u8)
    header = Age::Format.write_header([Age::Format::Stanza.new("X25519", ["ephemeral"], body)], Bytes.new(16, 0x01_u8))

    lines = header.lines(chomp: true)
    assert_equal "age-encryption.org/v1", lines[0]
    assert_equal "-> X25519 ephemeral", lines[1]
    assert_equal Age::Format.b64_encode(body), lines[2]
    assert lines[3].starts_with?("--- ")
    assert header.ends_with?("\n")
  end

  it "emits a blank line after a body that is a multiple of 48 bytes" do
    header = Age::Format.write_header([Age::Format::Stanza.new("X25519", ["a"], Bytes.new(48, 0x01_u8))], Bytes.new(16))
    assert header.includes?("\n\n--- "), "expected an empty base64 line before the footer, got: #{header.inspect}"
  end

  it "emits an empty body line for a zero-length body" do
    header = Age::Format.write_header([Age::Format::Stanza.new("X25519", ["a"], Bytes.empty)], Bytes.new(16))
    assert header.includes?("-> X25519 a\n\n--- ")
  end

  it "splits a 96-byte body into two base64 lines plus the required blank line" do
    header = Age::Format.write_header([Age::Format::Stanza.new("X25519", ["a"], Bytes.new(96, 0x01_u8))], Bytes.new(16))
    lines = header.lines(chomp: true)
    assert_equal 64, lines[2].size
    assert_equal 64, lines[3].size
    assert_equal "", lines[4]
    assert lines[5].starts_with?("--- ")
  end

  it "round-trips stanzas through write_header and parse_header" do
    stanzas = [
      Age::Format::Stanza.new("X25519", ["arg1"], Bytes.new(32, 0x11_u8)),
      Age::Format::Stanza.new("scrypt", ["salt", "8"], Bytes.new(0)),
    ]
    header = Age::Format.write_header(stanzas, Bytes.new(16, 0x02_u8))
    header_str, body = Age::Format.split(header.to_slice)
    parsed, mac, header_for_mac = Age::Format.parse_header(header_str)

    assert_equal 2, parsed.size
    assert_equal "X25519", parsed[0].type
    assert_equal ["arg1"], parsed[0].args
    assert_equal stanzas[0].body.hexstring, parsed[0].body.hexstring
    assert_equal "scrypt", parsed[1].type
    assert_equal ["salt", "8"], parsed[1].args
    assert_equal 0, parsed[1].body.size
    assert_equal 32, mac.size
    assert_equal 0, body.size
    assert header_for_mac.ends_with?("---")
    assert header_for_mac.includes?("-> scrypt salt 8\n")
  end

  it "reconstructs the exact MAC input that write_header signed" do
    stanzas = [Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 0x33_u8))]
    file_key = Bytes.new(16, 0x44_u8)
    header = Age::Format.write_header(stanzas, file_key)
    header_str, _ = Age::Format.split(header.to_slice)
    _, mac, header_for_mac = Age::Format.parse_header(header_str)

    hmac_key = Age::HKDF.sha256(file_key, Bytes.empty, "header".to_slice, 32)
    expected = Age::HMAC.digest(hmac_key, header_for_mac.to_slice)
    assert_equal expected.hexstring, mac.hexstring
  end

  describe ".write_header validation" do
    it "rejects an empty stanza list" do
      assert_raises_message(Age::Error, "no recipient stanzas") do
        Age::Format.write_header([] of Age::Format::Stanza, Bytes.new(16))
      end
    end

    it "accepts 1024 stanzas and rejects 1025" do
      stanza = Age::Format::Stanza.new("x", [] of String, Bytes.new(32))
      at_cap = Array.new(Age::Format::MAX_STANZAS) { stanza }
      header = Age::Format.write_header(at_cap, Bytes.new(16))
      parsed, _, _ = Age::Format.parse_header(header)
      assert_equal Age::Format::MAX_STANZAS, parsed.size

      assert_raises_message(Age::Error, "1024") do
        Age::Format.write_header(at_cap + [stanza], Bytes.new(16))
      end
    end

    it "accepts 128 arguments on a stanza and rejects 129" do
      body = Bytes.new(32)
      at_cap = Age::Format::Stanza.new("x", Array.new(Age::Format::MAX_STANZA_ARGS, "a"), body)
      header = Age::Format.write_header([at_cap], Bytes.new(16))
      parsed, _, _ = Age::Format.parse_header(header)
      assert_equal Age::Format::MAX_STANZA_ARGS, parsed.first.args.size

      over = Age::Format::Stanza.new("x", Array.new(Age::Format::MAX_STANZA_ARGS + 1, "a"), body)
      assert_raises_message(Age::Error, "128") do
        Age::Format.write_header([over], Bytes.new(16))
      end
    end

    it "accepts a header at MAX_HEADER_SIZE and rejects one byte over" do
      file_key = Bytes.new(16)
      body = Bytes.new(48 * 16_130)
      probe = Age::Format::Stanza.new("x", [] of String, body)
      slack = Age::Format::MAX_HEADER_SIZE - Age::Format.write_header([probe], file_key).bytesize
      assert slack > 0

      at_cap = Age::Format::Stanza.new("x", ["a" * (slack - 1)], body)
      header = Age::Format.write_header([at_cap], file_key)
      assert_equal Age::Format::MAX_HEADER_SIZE, header.bytesize
      parsed, _, _ = Age::Format.read_header(IO::Memory.new(header + "PAYLOAD"))
      assert_equal 1, parsed.size

      over = Age::Format::Stanza.new("x", ["a" * slack], body)
      assert_raises_message(Age::Error, "cannot exceed") do
        Age::Format.write_header([over], file_key)
      end
    end
  end

  describe ".split" do
    it "returns the raw body after the footer line" do
      data = "age-encryption.org/v1\n-> X25519 a\n...\n--- mac\nPAYLOAD".to_slice
      header, body = Age::Format.split(data)
      assert header.ends_with?("--- mac\n")
      assert_equal "PAYLOAD", String.new(body)
    end

    it "rejects a footer with no trailing newline, as Go does" do
      assert_raises(Age::Error) { Age::Format.split("age-encryption.org/v1\n--- mac".to_slice) }
    end

    it "raises when no footer line exists" do
      assert_raises(Age::Error) { Age::Format.split("age-encryption.org/v1\n-> X25519 a\n".to_slice) }
    end

    it "raises on empty input" do
      assert_raises(Age::Error) { Age::Format.split(Bytes.empty) }
    end

    it "accepts a header of exactly MAX_HEADER_SIZE and rejects one byte more" do
      footer = "--- #{Age::Format.b64_encode(Bytes.new(32, 0x01_u8))}\n"
      prefix = "age-encryption.org/v1\n-> X25519 "
      fill = Age::Format::MAX_HEADER_SIZE - prefix.bytesize - 2 - footer.bytesize
      exact = prefix + "a" * fill + "\n\n" + footer
      assert_equal Age::Format::MAX_HEADER_SIZE, exact.bytesize

      header, body = Age::Format.split(exact.to_slice + "PAYLOAD".to_slice)
      assert_equal exact, header
      assert_equal "PAYLOAD", String.new(body)

      too_big = prefix + "a" * (fill + 1) + "\n\n" + footer
      assert_raises_message(Age::Error, "header too large") do
        Age::Format.split(too_big.to_slice + "PAYLOAD".to_slice)
      end
    end

    it "rejects an oversized newline-free input while scanning" do
      data = Bytes.new(Age::Format::MAX_HEADER_SIZE + 1, 0x61_u8)
      assert_raises_message(Age::Error, "header too large") { Age::Format.split(data) }
    end
  end

  describe ".parse_header" do
    it "rejects a wrong magic line" do
      assert_raises(Age::Error) { Age::Format.parse_header("age-encryption.org/v2\n--- mac\n") }
    end

    it "rejects an empty header" do
      assert_raises(Age::Error) { Age::Format.parse_header("") }
    end

    it "rejects a missing footer" do
      assert_raises(Age::Error) { Age::Format.parse_header("age-encryption.org/v1\n-> X25519 a\n") }
    end

    it "rejects a malformed stanza line" do
      assert_raises(Age::Error) { Age::Format.parse_header("age-encryption.org/v1\nX25519 a\n--- mac\n") }
    end

    it "rejects a footer without a space" do
      assert_raises(Age::Error) { Age::Format.parse_header("age-encryption.org/v1\n---\n") }
    end

    it "rejects an invalid base64 body" do
      assert_raises(Age::Error) { Age::Format.parse_header("age-encryption.org/v1\n-> X25519 a\n!!!!\n--- mac\n") }
    end

    it "accepts a header of exactly MAX_HEADER_SIZE and rejects one byte more" do
      footer = "--- #{Age::Format.b64_encode(Bytes.new(32, 0x01_u8))}\n"
      prefix = "age-encryption.org/v1\n-> X25519 "
      fill = Age::Format::MAX_HEADER_SIZE - prefix.bytesize - 2 - footer.bytesize
      exact = prefix + "a" * fill + "\n\n" + footer
      assert_equal Age::Format::MAX_HEADER_SIZE, exact.bytesize

      stanzas, mac, _ = Age::Format.parse_header(exact)
      assert_equal 1, stanzas.size
      assert_equal "X25519", stanzas[0].type
      assert_equal 32, mac.size

      too_big = prefix + "a" * (fill + 1) + "\n\n" + footer
      assert_raises_message(Age::Error, "header too large") { Age::Format.parse_header(too_big) }
    end
  end

  describe "strict stanza shapes (Go ReadStanza and splitArgs)" do
    MAC = Age::Format.b64_encode(Bytes.new(32, 0x01_u8))

    def hdr(*lines : String) : String
      hdr_lines(lines.to_a)
    end

    def hdr_lines(lines : Array(String)) : String
      (["age-encryption.org/v1"] + lines + ["--- #{MAC}"]).join("\n") + "\n"
    end

    def full_line : String
      Age::Format.b64_encode(Bytes.new(48, 0x07_u8))
    end

    def reject(header : String)
      assert_raises(Age::Error) { Age::Format.parse_header(header) }
      assert_raises(Age::Error) { Age::Format.read_header(IO::Memory.new(header)) }
    end

    it "accepts the canonical shapes" do
      stanzas, _, _ = Age::Format.parse_header(hdr("-> X a b", ""))
      assert_equal 0, stanzas[0].body.size
      stanzas, _, _ = Age::Format.parse_header(hdr("-> X a b", full_line, ""))
      assert_equal 48, stanzas[0].body.size
      stanzas, _, _ = Age::Format.parse_header(hdr("-> X a b", full_line, "AAAA"))
      assert_equal 51, stanzas[0].body.size
    end

    it "requires the empty line after a body that is a multiple of 48 bytes" do
      reject hdr("-> X a", full_line)
    end

    it "rejects an extra blank line after a short body" do
      reject hdr("-> X a", "AAAA", "")
      reject hdr("-> X a", "", "")
    end

    it "rejects a body line longer than 64 columns" do
      reject hdr("-> X a", full_line + "AAAA", "")
      reject hdr("-> X a", full_line + "A", "")
    end

    it "rejects a stanza with an empty type" do
      reject hdr("-> ", "")
    end

    it "rejects doubled spaces, trailing spaces and tabs in arguments" do
      reject hdr("-> X  a", "")
      reject hdr("-> X a ", "")
      reject hdr("-> X a\tb", "")
      reject hdr("-> X 9\t", "")
    end

    it "rejects non-ASCII and control bytes in type and arguments" do
      reject hdr("-> X \u00e9", "")
      reject hdr("-> \u00e9 a", "")
      reject hdr("-> X \u007f", "")
    end

    it "rejects a line other than a stanza or footer after a short body" do
      reject hdr("-> X a", "AAAA", "stray")
    end

    it "rejects a header with no stanzas" do
      reject "age-encryption.org/v1\n--- #{MAC}\n"
    end

    it "rejects a footer MAC that is not 32 bytes or has extra arguments" do
      short = "age-encryption.org/v1\n-> X a\n\n--- #{Age::Format.b64_encode(Bytes.new(31))}\n"
      reject short
      reject "age-encryption.org/v1\n-> X a\n\n--- #{MAC} #{MAC}\n"
    end

    it "rejects a footer with no trailing newline" do
      reject "age-encryption.org/v1\n-> X a\n\n--- #{MAC}"
    end

    it "caps stanzas at 1024 and arguments at 128, like Go" do
      many_args = (["a"] * Age::Format::MAX_STANZA_ARGS).join(' ')
      Age::Format.parse_header(hdr("-> X #{many_args}", ""))
      reject hdr("-> X #{many_args} a", "")

      stanzas = (["-> X a", ""] * Age::Format::MAX_STANZAS)
      parsed, _, _ = Age::Format.parse_header(hdr_lines(stanzas))
      assert_equal Age::Format::MAX_STANZAS, parsed.size
      reject hdr_lines(stanzas + ["-> X a", ""])
    end
  end

  describe ".read_header" do
    it "reads a header and leaves the payload in the stream" do
      stanzas = [Age::Format::Stanza.new("X25519", ["arg"], Bytes.new(32, 0x55_u8))]
      header = Age::Format.write_header(stanzas, Bytes.new(16, 0x01_u8))
      io = IO::Memory.new((header + "PAYLOAD").to_slice)

      parsed, mac, header_for_mac = Age::Format.read_header(io)
      assert_equal 1, parsed.size
      assert_equal 32, mac.size
      assert header_for_mac.ends_with?("---")
      assert_equal "PAYLOAD", io.gets_to_end
    end

    it "raises when the stream ends before the footer" do
      assert_raises(Age::Error) { Age::Format.read_header(IO::Memory.new("age-encryption.org/v1\n-> X25519 a\n")) }
    end

    it "rejects an oversized header" do
      big = String.build do |io|
        io << "age-encryption.org/v1\n"
        100_000.times { io << "-> X25519 a\n" }
        io << "--- aaaa\n"
      end

      # The message is what pins the cap: without it a later parse failure
      # would satisfy the assertion just as well.
      assert_raises_message(Age::Error, "header too large") do
        Age::Format.read_header(IO::Memory.new(big))
      end
    end

    it "stops reading a newline-free stream at the header cap" do
      counting = CountingIO.new(16 * 1024 * 1024)
      assert_raises_message(Age::Error, "header too large") { Age::Format.read_header(counting) }
      assert counting.consumed <= Age::Format::MAX_HEADER_SIZE + 1, "consumed #{counting.consumed} bytes"
    end

    it "stops reading invalid UTF-8 without a newline at the header cap" do
      counting = CountingIO.new(16 * 1024 * 1024, 0xff_u8)
      assert_raises_message(Age::Error, "header too large") { Age::Format.read_header(counting) }
      assert counting.consumed <= Age::Format::MAX_HEADER_SIZE + 1
    end

    it "accepts a header of exactly MAX_HEADER_SIZE and rejects one byte more" do
      footer = "--- #{Age::Format.b64_encode(Bytes.new(32, 0x01_u8))}\n"
      prefix = "age-encryption.org/v1\n-> X25519 "
      fill = Age::Format::MAX_HEADER_SIZE - prefix.bytesize - 2 - footer.bytesize
      exact = prefix + "a" * fill + "\n\n" + footer
      assert_equal Age::Format::MAX_HEADER_SIZE, exact.bytesize

      io = IO::Memory.new(exact + "PAYLOAD")
      stanzas, _, _ = Age::Format.read_header(io)
      assert_equal 1, stanzas.size
      assert_equal "PAYLOAD", io.gets_to_end

      assert_raises_message(Age::Error, "header too large") do
        Age::Format.read_header(IO::Memory.new(prefix + "a" * (fill + 1) + "\n\n" + footer))
      end
    end
  end

  describe ".b64_encode" do
    it "matches the stdlib encoding with the padding stripped" do
      (0..80).each do |size|
        data = Random::Secure.random_bytes(size)
        assert_equal Base64.strict_encode(data).rstrip('='), Age::Format.b64_encode(data), "size #{size}"
      end
    end

    it "encodes an empty body as an empty string" do
      assert_equal "", Age::Format.b64_encode(Bytes.empty)
    end
  end

  describe ".b64_decode" do
    it "wraps Base64 errors in Age::Error" do
      assert_raises(Age::Error) { Age::Format.b64_decode("????") }
    end

    it "round-trips every length from 0 to 5 bytes" do
      (0..5).each do |size|
        data = Bytes.new(size) { |i| (0xa5 + i * 17).to_u8! }
        assert_equal data, Age::Format.b64_decode(Age::Format.b64_encode(data)), "size #{size}"
      end
    end

    it "rejects padding" do
      assert_raises(Age::Error) { Age::Format.b64_decode("AA==") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AAA=") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AAAA=") }
    end

    it "rejects non-zero unused trailing bits" do
      assert_equal Bytes[0], Age::Format.b64_decode("AA")
      assert_raises(Age::Error) { Age::Format.b64_decode("AB") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AP") }
      assert_equal Bytes[0, 0], Age::Format.b64_decode("AAA")
      assert_raises(Age::Error) { Age::Format.b64_decode("AAB") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AAD") }
    end

    it "rejects a length of one more than a multiple of four" do
      assert_raises(Age::Error) { Age::Format.b64_decode("A") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AAAAA") }
    end

    it "rejects whitespace and non-alphabet characters" do
      assert_raises(Age::Error) { Age::Format.b64_decode("AA AA") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AAAA\n") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AA\nAA") }
      assert_raises(Age::Error) { Age::Format.b64_decode("AA-_") }
    end
  end

  describe ".b64_decode_padded" do
    it "accepts padded standard base64 for SSH key files" do
      assert_equal Bytes[0], Age::Format.b64_decode_padded("AA==")
      assert_equal Bytes[0, 0], Age::Format.b64_decode_padded("AAA=")
    end
  end

  describe "non-canonical base64 in a real header" do
    # A genuine one-recipient file, with the last base64 character of a line
    # replaced by one that sets an unused trailing bit.
    def flip_last_char(line : String) : String
      alphabet = Age::Base64Codec::ALPHABET
      index = alphabet.index(line[-1]) || raise "not base64"
      line[0...-1] + alphabet[index ^ 1].to_s
    end

    # Magic, one stanza line, one body line and the footer, newline terminated.
    def sealed_header : String
      file = Age.encrypt("hello".to_slice, Age.keygen.public_key)
      String.new(file).lines(chomp: false)[0, 4].join
    end

    it "rejects a flipped unused bit in the footer MAC" do
      header = sealed_header
      lines = header.lines(chomp: true)
      lines[-1] = "--- " + flip_last_char(lines[-1][4..])
      tampered = lines.join("\n") + "\n"
      assert_raises_message(Age::Error, "non-canonical") { Age::Format.parse_header(tampered) }
      assert_raises_message(Age::Error, "non-canonical") { Age::Format.read_header(IO::Memory.new(tampered)) }
    end

    it "rejects a padded footer MAC" do
      lines = sealed_header.lines(chomp: true)
      lines[-1] += "="
      assert_raises(Age::Error) { Age::Format.parse_header(lines.join("\n") + "\n") }
    end

    it "rejects a flipped unused bit in a stanza body" do
      lines = sealed_header.lines(chomp: true)
      # Line 2 is the single body line: 32 bytes, so 43 characters.
      lines[2] = flip_last_char(lines[2])
      assert_raises_message(Age::Error, "non-canonical") { Age::Format.parse_header(lines.join("\n") + "\n") }
    end

    it "rejects a flipped unused bit in the X25519 stanza argument through decrypt" do
      keypair = Age.keygen
      file = String.new(Age.encrypt("hello".to_slice, keypair.public_key))
      lines = file.split('\n', 3)
      parts = lines[1].split(' ')
      parts[2] = flip_last_char(parts[2])
      lines[1] = parts.join(' ')
      assert_raises(Age::Error) { Age.decrypt(lines.join("\n").to_slice, keypair) }
    end
  end

  describe "CR in the header" do
    KEYPAIR = Age.keygen
    SEALED  = Age.encrypt("hello".to_slice, KEYPAIR.public_key)
    HEADER  = Age::Format.split(SEALED)[0]
    BODY    = SEALED[HEADER.bytesize, SEALED.size - HEADER.bytesize]
    LINES   = HEADER.split('\n')

    VARIANTS = {
      "crlf"     => HEADER.gsub("\n", "\r\n"),
      "stanza"   => ([LINES[0], LINES[1] + "\r"] + LINES[2..]).join("\n"),
      "version"  => HEADER.sub("v1\n", "v1\r\n"),
      "mid-line" => HEADER.sub("age-encryption.org/v1", "age-encryption.org\r/v1"),
    }

    it "rejects every CR variant in parse_header" do
      VARIANTS.each_value { |bad| assert_raises(Age::Error) { Age::Format.parse_header(bad) } }
    end

    it "rejects every CR variant in read_header" do
      VARIANTS.each_value do |bad|
        assert_raises(Age::Error) { Age::Format.read_header(IO::Memory.new(bad.to_slice + BODY)) }
      end
    end

    it "rejects every CR variant through Age.decrypt on Bytes" do
      VARIANTS.each_value { |bad| assert_raises(Age::Error) { Age.decrypt(bad.to_slice + BODY, KEYPAIR) } }
    end

    it "rejects every CR variant through Age.decrypt on IO" do
      VARIANTS.each_value do |bad|
        sink = IO::Memory.new
        assert_raises(Age::Error) { Age.decrypt(IO::Memory.new(bad.to_slice + BODY), sink, KEYPAIR) }
      end
    end

    it "still decrypts the unmodified file" do
      assert_equal "hello", String.new(Age.decrypt(SEALED, KEYPAIR))
    end
  end

  describe "MAC input reconstruction" do
    it "returns exactly the bytes write_header signed" do
      stanzas = [
        Age::Format::Stanza.new("X25519", ["arg1"], Bytes.new(32, 0x11_u8)),
        Age::Format::Stanza.new("scrypt", ["salt", "8"], Bytes.new(48, 0x22_u8)),
      ]
      header = Age::Format.write_header(stanzas, Bytes.new(16, 0x03_u8))
      header_str, _ = Age::Format.split(header.to_slice)
      _, _, header_for_mac = Age::Format.parse_header(header_str)

      footer = header_str.index("---") || raise "no footer"
      assert_equal header_str[0, footer + 3], header_for_mac
      assert_equal header_for_mac.bytesize, header_for_mac.to_slice.size
    end
  end
end
