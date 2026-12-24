require "../src/age-crystal"
require "../src/age/armor"
require "./support/minitest_helper"

ARMOR_AGE_CLI = Process.find_executable("age")

# IO#to_slice only exists on memory streams, so drain by hand.
private def armor_read_all(io : IO) : Bytes
  io.gets_to_end.to_slice
end

private def armor_decode(armored : String) : Bytes
  armor_read_all(Age::Armor::Reader.new(IO::Memory.new(armored)))
end

private def armor_read_in_steps(armored : String, chunk : Int32) : Bytes
  reader = Age::Armor::Reader.new(IO::Memory.new(armored))
  output = IO::Memory.new
  buffer = Bytes.new(chunk)
  while (n = reader.read(buffer)) > 0
    output.write(buffer[0, n])
  end
  output.to_slice
end

# Hands out at most `@step` bytes per read, so short reads must be handled.
private class TrickleIO < IO
  def initialize(@data : Bytes, @step : Int32)
    @pos = 0
  end

  def read(slice : Bytes) : Int32
    return 0 if @pos >= @data.size

    count = Math.min(Math.min(@step, slice.size), @data.size - @pos)
    @data[@pos, count].copy_to(slice)
    @pos += count
    count
  end

  def write(slice : Bytes) : NoReturn
    raise IO::Error.new "read only"
  end
end

private def armor_run_age_cli(args : Array(String), input : Bytes) : {Bool, Bytes}
  cli = ARMOR_AGE_CLI || raise "age CLI not installed"
  captured = IO::Memory.new
  status = Process.run(cli, args: args, input: IO::Memory.new(input), output: captured, error: Process::Redirect::Close)
  {status.success?, captured.to_slice.dup}
end

# An armored block with exactly one body line.
private def armor_with_body(body : String) : String
  "#{Age::Armor::BEGIN_MARKER}\n#{body}\n#{Age::Armor::END_MARKER}\n"
end

# Flips one unused trailing bit of the last non-pad character of a canonical
# base64 line. The decoded bytes stay the same under a lenient decoder, but
# the encoding stops being canonical, so a strict decoder must reject it.
private def armor_flip_trailing_bits(line : String) : String
  alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  chars = line.chars
  index = chars.size - 1
  while chars[index] == '='
    index -= 1
  end
  position = alphabet.index(chars[index]) || raise "unexpected base64 character"
  chars[index] = alphabet[position + 1]
  chars.join
end

# An age file whose armored body leaves `remainder` bytes in the last line,
# so the one- and two-byte final base64 quanta get exercised.
private def armor_file_with_remainder(public_key : Age::PublicKey, remainder : Int32) : Bytes
  (0..96).each do |length|
    file = Age.encrypt("x" * length, public_key)
    return file if file.size % Age::Armor::CHUNK_SIZE == remainder
  end
  raise "no small plaintext leaves armored remainder #{remainder}"
end

# Decodes armored text whose input arrives in reads of at most `step` bytes,
# so every read boundary inside the end marker and trailer gets exercised.
private def armor_decode_trickled(armored : String, step : Int32) : Bytes
  reader = Age::Armor::Reader.new(TrickleIO.new(armored.to_slice, step))
  output = IO::Memory.new
  buffer = Bytes.new(1024)
  while (n = reader.read(buffer)) > 0
    output.write(buffer[0, n])
  end
  output.to_slice
end

# Hands out the data in exactly two reads, split at `cut`, so a read boundary
# can be forced between any two bytes of the armor text.
private class CutIO < IO
  def initialize(@data : Bytes, @cut : Int32)
    @pos = 0
  end

  def read(slice : Bytes) : Int32
    stop = @pos < @cut ? @cut : @data.size
    count = Math.min(Math.min(stop - @pos, slice.size), @data.size - @pos)
    @data[@pos, count].copy_to(slice)
    @pos += count
    count
  end

  def write(slice : Bytes) : NoReturn
    raise IO::Error.new "read only"
  end
end

# Decodes armored text that arrives in two reads split at `cut` bytes.
private def armor_decode_cut(armored : String, cut : Int32) : Bytes
  reader = Age::Armor::Reader.new(CutIO.new(armored.to_slice, cut))
  output = IO::Memory.new
  buffer = Bytes.new(1024)
  while (n = reader.read(buffer)) > 0
    output.write(buffer[0, n])
  end
  output.to_slice
end

# True when the installed age CLI reports at least `major.minor`, so version
# specific probes can skip instead of failing on an older binary.
private def age_cli_at_least?(major : Int32, minor : Int32) : Bool
  cli = ARMOR_AGE_CLI || return false
  captured = IO::Memory.new
  status = Process.run(cli, args: ["--version"], output: captured, error: Process::Redirect::Close)
  return false unless status.success?
  match = captured.to_s.match(/(\d+)\.(\d+)/)
  return false unless match
  found_major = match[1].to_i
  found_minor = match[2].to_i
  found_major > major || (found_major == major && found_minor >= minor)
end

describe Age::Armor do
  describe ".encode" do
    it "estimates the armored size in Int64 without overflowing near 2 GiB" do
      assert_equal 2048_i64, Age::Armor.encoded_size_estimate(0)
      big = Age::Armor.encoded_size_estimate(Int32::MAX)
      assert_equal Int32::MAX.to_i64 * 4 // 3 * 65 // 64 + 2048, big
      assert big > Int32::MAX
      assert_equal 536_870_912_i64 * 4 // 3 * 65 // 64 + 2048, Age::Armor.encoded_size_estimate(536_870_912)
      assert_raises(Age::Error) { Age.buffer_capacity(big) }
    end

    it "wraps the body in the armor markers" do
      armored = String.new(Age::Armor.encode("hello".to_slice))
      lines = armored.lines(chomp: true)

      assert_equal Age::Armor::BEGIN_MARKER, lines.first
      assert_equal Age::Armor::END_MARKER, lines.last
      assert armored.ends_with?('\n'), "armored output must end with a newline"
    end

    it "emits an empty body for empty input" do
      armored = String.new(Age::Armor.encode(Bytes.empty))
      assert_equal "#{Age::Armor::BEGIN_MARKER}\n#{Age::Armor::END_MARKER}\n", armored
    end

    it "wraps body lines at 64 columns" do
      {0, 1, 47, 48, 49, 1024, 4096}.each do |size|
        armored = String.new(Age::Armor.encode(Random::Secure.random_bytes(size)))
        lines = armored.lines(chomp: true)[1..-2]

        lines.each { |line| assert line.size <= Age::Armor::LINE_WIDTH, "line of #{line.size} chars at size #{size}" }
        lines[0..-2].each { |line| assert_equal Age::Armor::LINE_WIDTH, line.size, "short non-final line at size #{size}" }
        assert_equal (size + Age::Armor::CHUNK_SIZE - 1) // Age::Armor::CHUNK_SIZE, lines.size
      end
    end

    it "streams from an IO without buffering the whole input" do
      data = Random::Secure.random_bytes(100_000)
      output = IO::Memory.new
      Age::Armor.encode(IO::Memory.new(data), output)
      assert_equal data.hexstring, armor_decode(output.to_s).hexstring
    end

    it "handles sources that return short reads" do
      data = Random::Secure.random_bytes(100)
      output = IO::Memory.new
      Age::Armor.encode(TrickleIO.new(data, 7), output)
      assert_equal data.hexstring, armor_decode(output.to_s).hexstring
    end
  end

  describe "Writer" do
    it "flushes staged base64 lines to the underlying IO" do
      output = IO::Memory.new
      writer = Age::Armor::Writer.new(output)
      writer.write(Random::Secure.random_bytes(1000))
      writer.flush

      lines = output.to_s.lines(chomp: true)
      assert_equal Age::Armor::BEGIN_MARKER, lines.first
      # 1000 bytes are 20 complete 64-column lines plus a 40-byte partial line
      # that must stay buffered until finish, or mid-stream padding would
      # corrupt the output.
      assert_equal 21, lines.size
      lines[1..].each { |line| assert_equal Age::Armor::LINE_WIDTH, line.size }
    end
  end

  describe "round trip" do
    it "survives encode and Reader for tricky sizes" do
      {0, 1, 2, 3, 47, 48, 49, 96, 1024}.each do |size|
        data = Random::Secure.random_bytes(size)
        armored = Age::Armor.encode(data)
        assert_equal data.hexstring, armor_decode(String.new(armored)).hexstring, "size #{size}"
      end
    end

    it "survives a 100_000 byte buffer" do
      data = Random::Secure.random_bytes(100_000)
      armored = Age::Armor.encode(data)
      assert_equal data.hexstring, armor_decode(String.new(armored)).hexstring
    end

    it "survives sizes that fill and cross the reader buffer" do
      {16_319, 16_380, 16_381, 16_383, 16_384, 32_767, 49_199}.each do |size|
        data = Random::Secure.random_bytes(size)
        armored = Age::Armor.encode(data)
        assert_equal data.hexstring, armor_decode(String.new(armored)).hexstring, "size #{size}"
      end
    end

    it "decodes a last line that fills all 64 columns and ends in padding" do
      # 47 bytes encode to 63 characters plus '=', so the final line is as wide
      # as a canonical one and has to take the per-line path.
      {47, 95, 143, 1007}.each do |size|
        data = Random::Secure.random_bytes(size)
        armored = String.new(Age::Armor.encode(data))
        last_body_line = armored.lines(chomp: true)[-2]

        assert_equal Age::Armor::LINE_WIDTH, last_body_line.size, "size #{size}"
        assert last_body_line.ends_with?('='), "size #{size}"
        assert_equal data.hexstring, armor_decode(armored).hexstring, "size #{size}"
      end
    end

    it "decodes input that arrives in short reads" do
      data = Random::Secure.random_bytes(40_000)
      armored = String.new(Age::Armor.encode(data))
      reader = Age::Armor::Reader.new(TrickleIO.new(armored.to_slice, 7))

      output = IO::Memory.new
      buffer = Bytes.new(1024)
      while (n = reader.read(buffer)) > 0
        output.write(buffer[0, n])
      end
      assert_equal data.hexstring, output.to_slice.hexstring
    end

    it "serves reads smaller than one decoded line from a remainder buffer" do
      data = Random::Secure.random_bytes(200)
      armored = String.new(Age::Armor.encode(data))

      assert_equal data.hexstring, armor_read_in_steps(armored, 1).hexstring
      assert_equal data.hexstring, armor_read_in_steps(armored, 7).hexstring
      assert_equal data.hexstring, armor_read_in_steps(armored, 48).hexstring
      assert_equal data.hexstring, armor_read_in_steps(armored, 4096).hexstring
    end

    it "streams an armored age file larger than the input buffer" do
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(1_100_000)
      reader = Age::Armor::Reader.new(IO::Memory.new(Age::Armor.encode(Age.encrypt(plaintext, keypair.public_key))))

      output = IO::Memory.new
      Age.decrypt(reader, output, keypair)
      assert_equal plaintext.hexstring, output.to_slice.hexstring
    end

    it "round trips an age file through Age.decrypt" do
      keypair = Age.keygen
      plaintext = "armored age file 🦝"
      armored = Age::Armor.encode(Age.encrypt(plaintext, keypair.public_key))

      # The reader stands in for the file itself, so streaming decryption works.
      reader = Age::Armor::Reader.new(IO::Memory.new(armored))
      output = IO::Memory.new
      Age.decrypt(reader, output, keypair)
      assert_equal plaintext, output.to_s
    end
  end

  describe "Reader" do
    it "reports EOF as a zero read" do
      reader = Age::Armor::Reader.new(IO::Memory.new(String.new(Age::Armor.encode("abc".to_slice))))
      armor_read_all(reader)
      assert_equal 0, reader.read(Bytes.new(16))
    end

    it "rejects text pasted around the armor" do
      armored = String.new(Age::Armor.encode("wrapped".to_slice))
      pasted = "Sure, here is your file:\n\n#{armored}\nLet me know if that helps.\n"
      assert_raises(Age::Error) { armor_decode(pasted) }
    end

    it "accepts CRLF line endings" do
      armored = String.new(Age::Armor.encode("crlf".to_slice)).gsub('\n', "\r\n")
      assert_equal "crlf", String.new(armor_decode(armored))
    end

    it "rejects whitespace around the marker lines" do
      armored = String.new(Age::Armor.encode("padded".to_slice))
      mangled = armored.lines(chomp: true).map { |line| "  #{line}  " }.join('\n') + '\n'
      assert_raises(Age::Error) { armor_decode(mangled) }
    end

    it "rejects a one-byte final line with flipped unused bits" do
      # "YQ==" is base64 for one byte. Flipping an unused trailing bit of the
      # last non-pad character keeps the decoded byte but breaks canonicity,
      # which the age CLI rejects as malleable and so must we.
      assert_equal "a", String.new(armor_decode(armor_with_body("YQ==")))
      assert_raises(Age::Error) { armor_decode(armor_with_body("YR==")) }
    end

    it "rejects a two-byte final line with flipped unused bits" do
      # "YWI=" is base64 for two bytes; "YWJ=" decodes to the same bytes under
      # a lenient decoder but is not the canonical encoding.
      assert_equal "ab", String.new(armor_decode(armor_with_body("YWI=")))
      assert_raises(Age::Error) { armor_decode(armor_with_body("YWJ=")) }
    end

    it "rejects a final line missing its padding" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("YQ")) }
      assert_raises(Age::Error) { armor_decode(armor_with_body("YWI")) }
    end

    it "rejects a padding character in the middle of a body line" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("AA=A")) }
    end

    it "rejects a padding character inside a full-width body line" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("A=AA" + "A" * 60)) }
    end

    it "works through IO#gets and IO#read_fully" do
      keypair = Age.keygen
      data = Age.encrypt(Random::Secure.random_bytes(150), keypair.public_key)
      reader = Age::Armor::Reader.new(IO::Memory.new(Age::Armor.encode(data)))

      first = reader.gets('\n', chomp: false) || raise "expected a header line"
      assert_equal "#{Age::Format::MAGIC}\n", first

      rest = Bytes.new(data.size - first.bytesize)
      reader.read_fully(rest)
      assert_equal data.hexstring, (first.to_slice + rest).hexstring
    end

    it "raises when the begin marker is missing" do
      assert_raises(Age::Error) { armor_decode("not armor at all\n") }
    end

    it "raises when the end marker is missing" do
      armored = String.new(Age::Armor.encode("truncated".to_slice))
      truncated = armored.lines(chomp: true)[0..-2].join('\n') + '\n'
      assert_raises(Age::Error) { armor_decode(truncated) }
    end

    it "treats a body-less armor as an empty stream" do
      # Encoding an empty payload produces exactly this, and the age CLI accepts
      # it too, so the round trip has to hold for zero bytes as well.
      empty = "#{Age::Armor::BEGIN_MARKER}\n#{Age::Armor::END_MARKER}\n"
      assert_equal 0, armor_decode(empty).size
    end

    it "raises on invalid base64" do
      invalid = "#{Age::Armor::BEGIN_MARKER}\nnot*base64\n#{Age::Armor::END_MARKER}\n"
      assert_raises(Age::Error) { armor_decode(invalid) }
    end

    it "raises on a body line wider than 64 characters" do
      wide = "#{Age::Armor::BEGIN_MARKER}\n#{Base64.strict_encode(Random::Secure.random_bytes(51))}\n#{Age::Armor::END_MARKER}\n"
      assert_raises(Age::Error) { armor_decode(wide) }
    end

    it "raises on a body line much wider than 64 characters" do
      wide = "#{Age::Armor::BEGIN_MARKER}\n#{"A" * 200}\n#{Age::Armor::END_MARKER}\n"
      assert_raises(Age::Error) { armor_decode(wide) }
    end

    it "rejects a long text preamble before the armor" do
      armored = String.new(Age::Armor.encode("long preamble".to_slice))
      pasted = ("x" * 20_000) + "\n" + armored
      assert_raises(Age::Error) { armor_decode(pasted) }
    end

    it "rejects leading whitespace beyond the cap" do
      armored = String.new(Age::Armor.encode("cap".to_slice))
      assert_raises(Age::Error) { armor_decode((" " * Age::Armor::MAX_WHITESPACE) + "\n" + armored) }
    end

    it "accepts leading whitespace up to the cap" do
      armored = String.new(Age::Armor.encode("cap".to_slice))
      padded = (" " * (Age::Armor::MAX_WHITESPACE - 1)) + "\n" + armored
      assert_equal "cap", String.new(armor_decode(padded))
    end

    it "decodes when the end marker and trailer split across reads" do
      data = Random::Secure.random_bytes(200)
      armored = String.new(Age::Armor.encode(data)) + " \t\n"
      {1, 2, 7, 33, 35, 64, 65, 66, 128}.each do |step|
        assert_equal data.hexstring, armor_decode_trickled(armored, step).hexstring, "step #{step}"
      end
    end

    it "accepts any run of trailing newlines under the whitespace cap" do
      # A newline 64 bytes past the start of a short last line or of the END
      # marker once made the reader take several lines as one.
      [1, 30, 47, 48, 49, 60, 200].each do |size|
        data = Bytes.new(size, 7_u8)
        armored = String.new(Age::Armor.encode(data)).chomp
        {"\n", "\r\n"}.each do |newline|
          (0..1023 // newline.bytesize).each do |count|
            text = armored + newline * count
            assert_equal data.hexstring, armor_decode(text).hexstring, "#{size} bytes, #{count} x #{newline.inspect}"
          end
        end
      end
    end

    it "treats Unicode whitespace around the block like Go" do
      data = "spaces".to_slice
      armored = String.new(Age::Armor.encode(data))
      points = [0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000] + (0x2000..0x200a).to_a
      points.each do |point|
        space = point.chr.to_s
        text = "#{space}\n#{armored}#{space}"
        {1, 2, 3, 34, 4096}.each do |step|
          assert_equal data.hexstring, armor_decode_trickled(text, step).hexstring, "U+#{point.to_s(16)}, step #{step}"
          opened = Age::Armor.detect(TrickleIO.new(text.to_slice, step))
          assert opened.is_a?(Age::Armor::Reader), "U+#{point.to_s(16)} not detected"
        end
      end
    end

    it "rejects characters that only resemble whitespace around the block" do
      armored = String.new(Age::Armor.encode("spaces".to_slice))
      ["\u200b", "\u2060", "\ufeff", "\u180e", "\u0084", "\xC2", "\xE2\x80", "\xA0"].each do |text|
        assert_raises(Age::Error) { armor_decode(armored + text) }
        assert_raises(Age::Error) { armor_decode("#{text}\n#{armored}") }
        refute Age::Armor.detect(IO::Memory.new("#{text}\n#{armored}")).is_a?(Age::Armor::Reader)
      end
    end

    it "rejects trailing data that splits across reads" do
      armored = String.new(Age::Armor.encode("split".to_slice)) + "GARBAGE\n"
      {1, 2, 33, 65}.each do |step|
        assert_raises(Age::Error) { armor_decode_trickled(armored, step) }
      end
    end

    it "decodes when the end marker straddles the input buffer refill" do
      # The reader refills its 16 KiB input buffer under the body, so place the
      # end marker on and around that boundary: 250 full body lines plus a
      # short closing line, shifted by a leading whitespace line.
      boundary = Age::Armor::Reader::INPUT_SIZE
      (0..40).each do |gap|
        wanted = boundary - gap - 36 - 65 * 250 - 1 - 1
        last = Math.min(64, wanted // 4 * 4)
        last = 4 if last < 4
        pad = wanted - last
        body = Array.new(250, "A" * 64) + ["A" * last]
        text = "#{" " * pad}\n#{Age::Armor::BEGIN_MARKER}\n#{body.join('\n')}\n#{Age::Armor::END_MARKER}\n"

        assert_equal 250 * 48 + last * 3 // 4, armor_decode(text).size, "gap #{gap}"
      end
    end

    it "decodes when the end marker and trailer coalesce into one read" do
      data = Random::Secure.random_bytes(150)
      armored = String.new(Age::Armor.encode(data)) + " \t\n"
      # The read boundary lands at the end marker, so the marker and the
      # trailing whitespace arrive together in the second read.
      cut = armored.size - 3 - (Age::Armor::END_MARKER.size + 1)
      assert_equal data.hexstring, armor_decode_cut(armored, cut).hexstring
    end

    it "decodes when a read boundary splits the end marker" do
      data = Random::Secure.random_bytes(150)
      armored = String.new(Age::Armor.encode(data)) + " \t\n"
      cut = armored.size - 3 - (Age::Armor::END_MARKER.size + 1) + 18
      assert_equal data.hexstring, armor_decode_cut(armored, cut).hexstring
    end

    it "decodes when a read boundary separates the end marker from its trailer" do
      data = Random::Secure.random_bytes(150)
      armored = String.new(Age::Armor.encode(data)) + " \t\n"
      cut = armored.size - 3
      assert_equal data.hexstring, armor_decode_cut(armored, cut).hexstring
    end

    it "decodes when reads arrive in 65-byte pieces" do
      data = Random::Secure.random_bytes(200)
      armored = String.new(Age::Armor.encode(data)) + "\n"
      assert_equal data.hexstring, armor_decode_trickled(armored, 65).hexstring
    end
  end

  # One spec per row of the differential table against age v1.4.0's armor
  # reader: the strict RFC 7468 structure it enforces and we now match.
  describe "strict structure" do
    it "accepts an unchanged armored file" do
      assert_equal "a", String.new(armor_decode(armor_with_body("YQ==")))
    end

    it "rejects data after the end marker" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("YQ==") + "GARBAGE\n") }
    end

    it "accepts short whitespace after the end marker" do
      assert_equal "a", String.new(armor_decode(armor_with_body("YQ==") + " \n"))
    end

    it "accepts 1023 spaces after the end marker" do
      assert_equal "a", String.new(armor_decode(armor_with_body("YQ==") + " " * 1023))
    end

    it "rejects 1024 spaces after the end marker" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("YQ==") + " " * 1024) }
    end

    it "rejects text before the begin marker" do
      assert_raises(Age::Error) { armor_decode("GARBAGE\n" + armor_with_body("YQ==")) }
    end

    it "accepts blank lines before the begin marker" do
      assert_equal "a", String.new(armor_decode("\n\n" + armor_with_body("YQ==")))
    end

    it "accepts CRLF line endings throughout the file" do
      crlf = armor_with_body("YQ==").gsub('\n', "\r\n")
      assert_equal "a", String.new(armor_decode(crlf))
    end

    it "rejects a trailing space on a body line" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("A" * 64 + " ")) }
    end

    it "rejects an empty line inside the body" do
      text = "#{Age::Armor::BEGIN_MARKER}\n#{"A" * 64}\n\n#{Age::Armor::END_MARKER}\n"
      assert_raises(Age::Error) { armor_decode(text) }
    end

    it "rejects a full body line split into two half lines" do
      text = "#{Age::Armor::BEGIN_MARKER}\n#{"A" * 32}\n#{"A" * 32}\n#{Age::Armor::END_MARKER}\n"
      assert_raises(Age::Error) { armor_decode(text) }
    end

    it "rejects a body line of 128 characters" do
      assert_raises(Age::Error) { armor_decode(armor_with_body("A" * 128)) }
    end

    it "accepts no newline after the end marker" do
      assert_equal "a", String.new(armor_decode(armor_with_body("YQ==").rstrip('\n')))
    end

    it "rejects junk appended to the end marker" do
      text = "#{Age::Armor::BEGIN_MARKER}\nYQ==\n#{Age::Armor::END_MARKER}xyz\n"
      assert_raises(Age::Error) { armor_decode(text) }
    end

    it "rejects a space appended to the end marker" do
      text = "#{Age::Armor::BEGIN_MARKER}\nYQ==\n#{Age::Armor::END_MARKER} \n"
      assert_raises(Age::Error) { armor_decode(text) }
    end

    it "rejects a space appended to the begin marker" do
      text = "#{Age::Armor::BEGIN_MARKER} \nYQ==\n#{Age::Armor::END_MARKER}\n"
      assert_raises(Age::Error) { armor_decode(text) }
    end
  end

  describe ".detect" do
    it "passes binary input through unchanged" do
      keypair = Age.keygen
      ciphertext = Age.encrypt("binary path", keypair.public_key)

      detected = Age::Armor.detect(IO::Memory.new(ciphertext))
      output = IO::Memory.new
      IO.copy(detected, output)
      assert_equal ciphertext.hexstring, output.to_slice.hexstring
    end

    it "passes input with invalid UTF-8 through unchanged" do
      data = Random::Secure.random_bytes(500)
      detected = Age::Armor.detect(IO::Memory.new(data))
      output = IO::Memory.new
      IO.copy(detected, output)
      assert_equal data.hexstring, output.to_slice.hexstring
    end

    it "decodes armored output" do
      keypair = Age.keygen
      ciphertext = Age.encrypt("armored path", keypair.public_key)
      armored = Age::Armor.encode(ciphertext)

      detected = Age::Armor.detect(IO::Memory.new(armored))
      assert_equal "armored path", Age.decrypt_string(armor_read_all(detected), keypair.secret_key)
    end

    it "rejects armor preceded by pasted text" do
      keypair = Age.keygen
      ciphertext = Age.encrypt("pasted path", keypair.public_key)
      pasted = "Here you go:\n\n" + String.new(Age::Armor.encode(ciphertext))

      # Not treated as armor, so decryption reports the usual header error.
      detected = Age::Armor.detect(IO::Memory.new(pasted))
      output = IO::Memory.new
      IO.copy(detected, output)
      assert_equal pasted, output.to_s
      assert_raises(Age::Error) { Age.decrypt(pasted.to_slice, keypair) }
    end

    it "passes a long text preamble through unchanged" do
      junk = ("y" * 100 + "\n") * 1000
      detected = Age::Armor.detect(IO::Memory.new(junk))
      output = IO::Memory.new
      IO.copy(detected, output)
      assert_equal junk, output.to_s
    end

    it "still reports garbage as an age error downstream" do
      keypair = Age.keygen
      garbage = Random::Secure.random_bytes(300)
      detected = Age::Armor.detect(IO::Memory.new(garbage))
      assert_raises(Age::Error) { Age.decrypt(detected, IO::Memory.new, keypair) }
    end
  end

  describe "age CLI interop" do
    it "decodes armored output from the age CLI" do
      skip_cli "age CLI not installed" unless ARMOR_AGE_CLI
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(50_000)

      ok, armored = armor_run_age_cli(["-a", "-e", "-r", keypair.public_key.value], plaintext)
      assert ok, "age failed to encrypt"

      decoded = armor_read_all(Age::Armor::Reader.new(IO::Memory.new(armored)))
      assert_equal plaintext.hexstring, Age.decrypt(decoded, keypair.secret_key).hexstring
    end

    it "writes armor the age CLI decrypts" do
      skip_cli "age CLI not installed" unless ARMOR_AGE_CLI
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(70_000)

      File.tempfile("age-identity") do |file|
        file.print(keypair.secret_key.value)
        file.flush

        armored = Age::Armor.encode(Age.encrypt(plaintext, keypair.public_key))
        ok, recovered = armor_run_age_cli(["-d", "-i", file.path], armored)
        assert ok, "age failed to decrypt our armored output"
        assert_equal plaintext.hexstring, recovered.hexstring
      end
    end

    it "rejects the same non-canonical last lines as the age CLI" do
      skip_cli "age CLI not installed" unless ARMOR_AGE_CLI
      keypair = Age.keygen

      File.tempfile("age-identity") do |identity|
        identity.print(keypair.secret_key.value)
        identity.flush

        {1, 2}.each do |remainder|
          file = armor_file_with_remainder(keypair.public_key, remainder)
          lines = String.new(Age::Armor.encode(file)).lines(chomp: true)
          last_line = lines[-2]
          assert last_line.ends_with?('='), "remainder #{remainder} should leave a padded last line"

          {
            "flipped unused bits" => armor_flip_trailing_bits(last_line),
            "missing padding"     => last_line.rstrip('='),
            "mid-line padding"    => last_line.insert(1, '='),
          }.each do |label, mutated|
            lines[-2] = mutated
            mangled = lines.join('\n') + '\n'

            assert_raises(Age::Error) { Age.decrypt(mangled.to_slice, keypair) }
            ok, _ = armor_run_age_cli(["-d", "-i", identity.path], mangled.to_slice)
            refute ok, "age CLI accepted #{label} for remainder #{remainder}"
          end
        end
      end
    end

    it "agrees with the age CLI on strict armor structure" do
      skip_cli "age CLI not installed" unless ARMOR_AGE_CLI
      keypair = Age.keygen
      file = armor_file_with_remainder(keypair.public_key, 1)
      plaintext = Age.decrypt(file, keypair)
      armored = String.new(Age::Armor.encode(file))
      lines = armored.lines(chomp: true)

      replace = ->(index : Int32, text : String) {
        copy = lines.dup
        copy[index] = text
        copy.join('\n') + '\n'
      }
      split_second = lines[1][32, 32]
      split_file = lines.dup
      split_file[1] = lines[1][0, 32]
      split_file.insert(2, split_second)
      empty_line = lines.dup
      empty_line.insert(2, "")

      cases = {
        "unchanged"                   => {armored, true},
        "GARBAGE after END"           => {armored + "GARBAGE\n", false},
        "short whitespace after END"  => {armored + " \n", true},
        "1023 spaces after END"       => {armored + " " * 1023, true},
        "1024 spaces after END"       => {armored + " " * 1024, false},
        "text before BEGIN"           => {"GARBAGE\n" + armored, false},
        "CRLF line endings"           => {armored.gsub('\n', "\r\n"), true},
        "trailing space on body line" => {replace.call(1, lines[1] + " "), false},
        "empty line inside the body"  => {empty_line.join('\n') + '\n', false},
        "body line split in two"      => {split_file.join('\n') + '\n', false},
        "128-char body line"          => {replace.call(1, "A" * 128), false},
        "no newline after END"        => {armored[0...-1], true},
        "END line plus xyz"           => {replace.call(-1, lines[-1] + "xyz"), false},
        "END line plus a space"       => {replace.call(-1, lines[-1] + " "), false},
        "BEGIN line plus a space"     => {replace.call(0, lines[0] + " "), false},
      }

      File.tempfile("age-identity") do |identity|
        identity.print(keypair.secret_key.value)
        identity.flush

        cases.each do |label, (input, expected)|
          if expected
            assert_equal plaintext.hexstring, Age.decrypt(input.to_slice, keypair).hexstring, label
          else
            assert_raises(Age::Error) { Age.decrypt(input.to_slice, keypair) }
          end

          ok, recovered = armor_run_age_cli(["-d", "-i", identity.path], input.to_slice)
          if expected
            assert ok, "age CLI rejected #{label}"
            assert_equal plaintext.hexstring, recovered.hexstring, label
          else
            refute ok, "age CLI accepted #{label}"
          end
        end
      end
    end

    it "agrees with the age CLI on blank lines before the begin marker" do
      skip_cli "age CLI not installed" unless ARMOR_AGE_CLI
      skip "age CLI older than 1.4.0" unless age_cli_at_least?(1, 4)
      keypair = Age.keygen
      file = Age.encrypt("leading blank lines", keypair.public_key)
      armored = "\n\n" + String.new(Age::Armor.encode(file))

      assert_equal "leading blank lines", Age.decrypt_string(armored.to_slice, keypair)

      File.tempfile("age-identity") do |identity|
        identity.print(keypair.secret_key.value)
        identity.flush

        ok, recovered = armor_run_age_cli(["-d", "-i", identity.path], armored.to_slice)
        assert ok, "age CLI rejected leading blank lines"
        assert_equal "leading blank lines", String.new(recovered)
      end
    end

    it "matches the age CLI armor structure" do
      skip_cli "age CLI not installed" unless ARMOR_AGE_CLI
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(1000)

      ok, cli_armored = armor_run_age_cli(["-a", "-e", "-r", keypair.public_key.value], plaintext)
      assert ok, "age failed to encrypt"
      ours = String.new(Age::Armor.encode(Age.encrypt(plaintext, keypair.public_key)))

      cli_lines = String.new(cli_armored).lines(chomp: true)
      our_lines = ours.lines(chomp: true)

      assert_equal cli_lines.first, our_lines.first
      assert_equal cli_lines.last, our_lines.last
      assert ours.ends_with?('\n')
      assert_equal cli_lines.size, our_lines.size
      our_lines[1..-2].each { |line| assert_equal 64, line.size }
      first_line = Age::Armor::Reader.new(IO::Memory.new(ours)).gets('\n', chomp: true)
      assert_equal Age::Format::MAGIC, first_line
    end
  end
end
