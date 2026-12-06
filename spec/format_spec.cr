require "./support/minitest_helper"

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

  describe ".split" do
    it "returns the raw body after the footer line" do
      data = "age-encryption.org/v1\n-> X25519 a\n...\n--- mac\nPAYLOAD".to_slice
      header, body = Age::Format.split(data)
      assert header.ends_with?("--- mac\n")
      assert_equal "PAYLOAD", String.new(body)
    end

    it "accepts a footer with no trailing newline" do
      data = "age-encryption.org/v1\n--- mac".to_slice
      header, body = Age::Format.split(data)
      assert header.ends_with?("--- mac")
      assert_equal 0, body.size
    end

    it "raises when no footer line exists" do
      assert_raises(Age::Error) { Age::Format.split("age-encryption.org/v1\n-> X25519 a\n".to_slice) }
    end

    it "raises on empty input" do
      assert_raises(Age::Error) { Age::Format.split(Bytes.empty) }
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
