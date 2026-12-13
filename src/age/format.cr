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

    record Stanza, type : String, args : Array(String), body : Bytes

    # Serialises stanzas + MAC into the age header string (including the trailing newline).
    def self.write_header(stanzas : Array(Stanza), file_key : Bytes) : String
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
      mac = HMAC.digest(hmac_key, io.to_slice)
      io.print " "
      io.puts b64_encode(mac)

      io.to_s
    end

    # Parses the header portion of an age file.
    # Returns {stanzas, mac_bytes, header_for_mac_string}.
    def self.parse_header(header : String) : {Array(Stanza), Bytes, String}
      # String#lines(chomp: true) strips a trailing CR, which would drop that byte
      # from the rebuilt MAC input below. age forbids CR anywhere in a header, so
      # reject it up front; with LF-only input the rebuild is byte-exact.
      reject_cr(header)

      lines = header.lines(chomp: true)
      raise Age::Error.new("Invalid age header: missing magic line") if lines.empty?
      raise Age::Error.new("Invalid age header: wrong magic '#{lines[0]}'") if lines[0] != MAGIC

      stanzas = [] of Stanza
      i = 1

      while i < lines.size
        line = lines[i]
        break if line.starts_with?("---")

        raise Age::Error.new("Expected stanza line starting with '->', got: #{line[0, 4]}") unless line.starts_with?("-> ")
        parts = line[3..].split(' ')
        raise Age::Error.new("Stanza missing type") if parts.empty?
        type = parts[0]
        args = parts[1..]

        i += 1
        body_lines = [] of String
        while i < lines.size && !lines[i].starts_with?("->") && !lines[i].starts_with?("---")
          body_lines << lines[i]
          i += 1
        end

        body = b64_decode(body_lines.join)
        stanzas << Stanza.new(type, args, body)
      end

      raise Age::Error.new("Age header missing '---' footer") if i >= lines.size

      footer = lines[i]
      raise Age::Error.new("Invalid footer line") unless footer.starts_with?("--- ")
      mac = b64_decode(footer[4..])

      # Reconstruct the bytes the MAC was computed over: everything up to and including "--- "
      header_for_mac = String.build do |io|
        i.times { |k| io << lines[k] << '\n' }
        io << "---"
      end

      {stanzas, mac, header_for_mac}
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
        nl = pos
        while nl < data.size && data[nl] != 10_u8
          nl += 1
        end

        # Check if this line starts with "--- "
        if nl - pos >= 4 &&
           data[pos] == 45_u8 &&     # '-'
           data[pos + 1] == 45_u8 && # '-'
           data[pos + 2] == 45_u8 && # '-'
           data[pos + 3] == 32_u8    # ' '
          header_end = nl < data.size ? nl + 1 : nl
          body_start = nl < data.size ? nl + 1 : data.size
          return {String.new(data[0, header_end]), data[body_start, data.size - body_start]}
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
          # A final line without a newline can still be the footer.
          break if footer_line?(header, line_start)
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
      buf = header.to_slice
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
