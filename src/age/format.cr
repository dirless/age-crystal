require "base64"

module Age
  # Table driven base64 for writers that encode many short blocks. The stdlib
  # API allocates a String per call, which is too much garbage for the header
  # writer and the armor writer; these write into a caller owned buffer instead.
  #
  # The encoders write through pointers and do not bounds check, so dst has to
  # have room for 4 * ((src.size + 2) // 3) bytes past offset.
  #
  # It lives here rather than in its own file because every caller already
  # requires this one.
  module Base64Codec
    ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    PAD      = '='.ord.to_u8

    # Encodes src, whose size must be a multiple of 3, into dst at offset,
    # without padding. Returns the offset just past the last byte written.
    def self.encode_groups(src : Bytes, dst : Bytes, offset : Int32 = 0) : Int32
      chars = ALPHABET.to_unsafe
      source = src.to_unsafe
      target = dst.to_unsafe + offset
      index = 0
      size = src.size
      while index < size
        first = source[index]
        second = source[index + 1]
        third = source[index + 2]
        target[0] = chars[first >> 2]
        target[1] = chars[((first & 0x03) << 4) | (second >> 4)]
        target[2] = chars[((second & 0x0f) << 2) | (third >> 6)]
        target[3] = chars[third & 0x3f]
        target += 4
        index += 3
      end
      offset + size // 3 * 4
    end

    # Encodes any length of src into dst at offset, padding with '=' as the
    # stdlib does. Returns the offset just past the last byte written.
    def self.encode_padded(src : Bytes, dst : Bytes, offset : Int32 = 0) : Int32
      full = src.size // 3 * 3
      result = full == 0 ? offset : encode_groups(src[0, full], dst, offset)
      chars = ALPHABET.to_unsafe
      target = dst.to_unsafe + result
      case src.size - full
      when 1
        first = src[full]
        target[0] = chars[first >> 2]
        target[1] = chars[(first & 0x03) << 4]
        target[2] = PAD
        target[3] = PAD
        result += 4
      when 2
        first = src[full]
        second = src[full + 1]
        target[0] = chars[first >> 2]
        target[1] = chars[((first & 0x03) << 4) | (second >> 4)]
        target[2] = chars[(second & 0x0f) << 2]
        target[3] = PAD
        result += 4
      end
      result
    end
  end

  # Serialises and parses the age text header (https://age-encryption.org/v1).
  module Format
    MAGIC = "age-encryption.org/v1"

    # Cap on buffered header bytes, so hostile input cannot exhaust memory.
    MAX_HEADER_SIZE = 1 << 20

    # Caps from age v1.4.0 internal/format (maxRecipientStanzas, maxStanzaArgs).
    # Go allows the type plus 128 arguments on one stanza line.
    MAX_STANZAS     = 1024
    MAX_STANZA_ARGS =  128

    # A full stanza body line: 48 bytes encode to 64 unpadded base64 columns.
    BODY_COLUMNS = 64

    record Stanza, type : String, args : Array(String), body : Bytes

    # Serialises stanzas + MAC into the age header string (including the trailing newline).
    # Raises Age::Error for anything its own parser would refuse: an empty stanza
    # list, more than MAX_STANZAS stanzas, more than MAX_STANZA_ARGS arguments on
    # one stanza, a type or argument with invalid characters (a space or newline
    # would write extra arguments or stanzas no recipient produced), or a
    # serialized header larger than MAX_HEADER_SIZE.
    def self.write_header(stanzas : Array(Stanza), file_key : Bytes) : String
      raise Age::Error.new("Age header has no recipient stanzas") if stanzas.empty?
      if stanzas.size > MAX_STANZAS
        raise Age::Error.new("A header cannot hold more than #{MAX_STANZAS} recipient stanzas")
      end

      stanzas.each do |s|
        if s.args.size > MAX_STANZA_ARGS
          raise Age::Error.new("A stanza cannot have more than #{MAX_STANZA_ARGS} arguments")
        end
        unless valid_string?(s.type) && s.args.all? { |arg| valid_string?(arg) }
          raise Age::Error.new("Invalid stanza: the type and every argument must be non-empty printable ASCII without spaces")
        end
      end

      io = IO::Memory.new
      io.puts MAGIC

      stanzas.each do |s|
        io.puts "-> #{([s.type] + s.args).join(' ')}"
        write_b64_body(io, s.body)
      end

      # Write "--- " then compute MAC over everything so far (that is the MAC input).
      # IO::Memory#to_slice is a view of the buffer, and nothing is written to io
      # before the digest is complete, so the view stays valid.
      io.print "---"
      hmac_key = HKDF.sha256(file_key, Bytes.new(0), "header".to_slice, 32)
      begin
        mac = HMAC.digest(hmac_key, io.to_slice)
      ensure
        Secure.zeroize(hmac_key)
      end
      io.print " "
      io.puts b64_encode(mac)

      header = io.to_s
      if header.bytesize > MAX_HEADER_SIZE
        raise Age::Error.new("A header cannot exceed #{MAX_HEADER_SIZE} bytes")
      end
      header
    end

    # Parses the header portion of an age file.
    # Returns {stanzas, mac_bytes, header_for_mac_string}.
    def self.parse_header(header : String) : {Array(Stanza), Bytes, String}
      raise Age::Error.new("Invalid age header: header too large") if header.bytesize > MAX_HEADER_SIZE
      # String#lines(chomp: true) strips a trailing CR, which would drop that byte
      # from the rebuilt MAC input below. age forbids CR anywhere in a header, so
      # reject it up front; with LF-only input the rebuild is byte-exact.
      reject_cr(header)
      # Go reads every header line, the footer included, with ReadBytes('\n') and
      # fails at EOF, so a header must end in a newline (format.go Parse).
      raise Age::Error.new("Invalid age header: missing trailing newline") unless header.ends_with?('\n')

      lines = header.lines(chomp: true)
      raise Age::Error.new("Invalid age header: missing magic line") if lines.empty?
      raise Age::Error.new("Invalid age header: wrong magic '#{error_fragment(lines[0])}'") if lines[0] != MAGIC

      stanzas = [] of Stanza
      i = 1

      # Go peeks for the "--- " prefix to find the footer; any other line must open
      # a stanza (format.go Parse / ReadStanza).
      while i < lines.size && !lines[i].starts_with?("--- ")
        raise Age::Error.new("Age header has more than #{MAX_STANZAS} recipient stanzas") if stanzas.size >= MAX_STANZAS
        stanza, i = parse_stanza(lines, i)
        stanzas << stanza
      end

      raise Age::Error.new("Age header missing '--- ' footer") if i >= lines.size
      raise Age::Error.new("Age header has no recipient stanzas") if stanzas.empty?
      raise Age::Error.new("Invalid age header: data after footer") unless i == lines.size - 1
      mac = parse_footer(lines[i])

      # Reconstruct the bytes the MAC was computed over: everything up to and including "---"
      header_for_mac = String.build do |io|
        i.times { |k| io << lines[k] << '\n' }
        io << "---"
      end

      {stanzas, mac, header_for_mac}
    end

    # Parses the stanza opening at lines[i]; returns it and the next line index.
    private def self.parse_stanza(lines : Array(String), i : Int32) : {Stanza, Int32}
      line = lines[i]
      raise Age::Error.new("Expected stanza line starting with '-> ', got: #{error_fragment(line[0, 4])}") unless line.starts_with?("-> ")
      # splitArgs: type and args are all non-empty strings of bytes 33..126
      # separated by single spaces, and a stanza needs at least a type.
      parts = line.byte_slice(3).split(' ')
      raise Age::Error.new("Stanza has too many arguments") if parts.size > MAX_STANZA_ARGS + 1
      parts.each do |part|
        raise Age::Error.new("Malformed stanza line: invalid type or argument") unless valid_string?(part)
      end

      i += 1
      # Body lines are strict base64 of at most 48 bytes (64 columns); the body
      # ends at the first line shorter than 64 columns, which may be empty
      # (ReadStanza: "A stanza body always ends with a short line").
      body = IO::Memory.new
      loop do
        raise Age::Error.new("Age header ended inside a stanza body") if i >= lines.size
        body_line = lines[i]
        i += 1
        raise Age::Error.new("Malformed body line: too long") if body_line.bytesize > BODY_COLUMNS
        body.write b64_decode(body_line)
        break if body_line.bytesize < BODY_COLUMNS
      end
      {Stanza.new(parts[0], parts[1..], body.to_slice.dup), i}
    end

    # The footer is "--- " plus exactly one canonical base64 argument, a 32-byte
    # MAC (format.go Parse).
    private def self.parse_footer(footer : String) : Bytes
      raise Age::Error.new("Invalid footer line") unless footer.starts_with?("--- ")
      mac_text = footer.byte_slice(4)
      raise Age::Error.new("Invalid footer line") unless valid_string?(mac_text)
      mac = b64_decode(mac_text)
      raise Age::Error.new("Invalid footer line: MAC must be 32 bytes") unless mac.size == 32
      mac
    end

    # Go's isValidString: non-empty, every byte in 33..126.
    private def self.valid_string?(s : String) : Bool
      return false if s.empty?
      s.to_slice.all? { |c| c >= 33_u8 && c <= 126_u8 }
    end

    # Header text comes straight from a possibly hostile file, and an error
    # message may be printed to a terminal, so quoted pieces are scrubbed of
    # control characters and capped.
    private def self.error_fragment(text : String) : String
      Plugin::MessageText.fragment(text)
    end

    private def self.reject_cr(header : String) : Nil
      raise Age::Error.new("Invalid age header: carriage return not allowed") if header.includes?('\r')
    end

    # Splits raw age file bytes into (header_string, body_bytes).
    #
    # A helper for callers that already hold the whole file in memory: Age.decrypt
    # streams through Format.read_header on the open IO instead, so nothing inside
    # this shard calls split.
    def self.split(data : Bytes) : {String, Bytes}
      pos = 0
      while pos < data.size
        raise Age::Error.new("Invalid age file: header too large") if pos >= MAX_HEADER_SIZE
        nl = pos
        while nl < data.size && data[nl] != 10_u8
          nl += 1
          if nl >= MAX_HEADER_SIZE && nl < data.size
            raise Age::Error.new("Invalid age file: header too large")
          end
        end

        # Check if this line starts with "--- "
        if footer_line?(data, pos)
          # Go reads the footer with ReadBytes('\n'), so it must end in a newline.
          raise Age::Error.new("Invalid age file: footer line has no trailing newline") if nl >= data.size
          return {String.new(data[0, nl + 1]), data[nl + 1, data.size - nl - 1]}
        end

        pos = nl + 1
      end

      raise Age::Error.new("Invalid age file: no '---' footer found")
    end

    # Reads and parses an age header from a stream, leaving the payload in io.
    # Returns {stanzas, mac_bytes, header_for_mac_string}.
    def self.read_header(io : IO) : {Array(Stanza), Bytes, String}
      # Works on bytes, one at a time, so memory and consumption are capped at
      # MAX_HEADER_SIZE + 1 bytes however the stream is shaped (IO#gets would
      # buffer a whole newline-free line before any size check).
      header = IO::Memory.new(256)
      line_start = 0
      loop do
        byte = io.read_byte
        if byte.nil?
          raise Age::Error.new("Invalid age file: no '---' footer found")
        end
        raise Age::Error.new("Invalid age file: header too large") if header.size >= MAX_HEADER_SIZE
        header.write_byte byte
        if byte == 0x0a_u8
          break if footer_line?(header, line_start)
          line_start = header.size.to_i
        end
      end
      parse_header(header.to_s)
    end

    # True when the line starting at line_start begins with "--- ".
    private def self.footer_line?(header : IO::Memory, line_start : Int32) : Bool
      footer_line?(header.to_slice, line_start)
    end

    private def self.footer_line?(buf : Bytes, line_start : Int32) : Bool
      buf.size - line_start >= 4 &&
        buf[line_start] == 45_u8 && buf[line_start + 1] == 45_u8 &&
        buf[line_start + 2] == 45_u8 && buf[line_start + 3] == 32_u8
    end

    # Encodes body bytes in 48-byte chunks (= 64 base64 chars/line).
    # Appends an empty line when body.size is divisible by 48 (spec requirement).
    private def self.write_b64_body(io : IO, body : Bytes)
      line = Bytes.new(48 // 3 * 4 + 1)
      i = 0
      while i < body.size
        chunk_end = {i + 48, body.size}.min
        width = Base64Codec.encode_padded(body[i, chunk_end - i], line)
        # Stanza bodies are canonical unpadded base64; '=' only ever pads the end.
        while width > 0 && line[width - 1] == Base64Codec::PAD
          width -= 1
        end
        line[width] = 0x0a_u8
        io.write(line[0, width + 1])
        i = chunk_end
      end
      io.write_byte 0x0a_u8 if body.size % 48 == 0
    end

    def self.b64_encode(data : Bytes) : String
      buffer = Bytes.new(data.size * 4 // 3 + 4)
      width = Base64Codec.encode_padded(data, buffer)
      while width > 0 && buffer[width - 1] == Base64Codec::PAD
        width -= 1
      end
      String.new(buffer[0, width])
    end

    # Strict decoder for the age format: unpadded standard base64 in canonical
    # form, matching Go's base64.RawStdEncoding.Strict(). Stdlib decoding alone
    # would accept padding, embedded whitespace and non-zero unused trailing
    # bits, so the result is re-encoded and compared with the input.
    def self.b64_decode(s : String) : Bytes
      bytes = b64_decode_padded(s)
      raise Age::Error.new("Invalid base64: non-canonical encoding") unless b64_encode(bytes) == s
      bytes
    end

    # Lenient decoder for SSH key files (authorized_keys lines and OpenSSH
    # private key PEM bodies), which use padded standard base64. Not for age
    # headers or stanzas: use b64_decode there.
    def self.b64_decode_padded(s : String) : Bytes
      Base64.decode(s)
    rescue e : Base64::Error
      raise Age::Error.new("Invalid base64: #{e.message}")
    end
  end
end
