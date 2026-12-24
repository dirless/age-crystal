require "base64"
require "./format"

module Age
  # ASCII armor for age files: the PEM-like text form written by `age -a`.
  # https://age-encryption.org/v1#armor
  module Armor
    BEGIN_MARKER = "-----BEGIN AGE ENCRYPTED FILE-----"
    END_MARKER   = "-----END AGE ENCRYPTED FILE-----"

    # 48 input bytes encode to exactly 64 base64 characters, that is one line.
    CHUNK_SIZE = 48
    LINE_WIDTH = 64

    # Whitespace tolerated before the BEGIN marker and after the END marker,
    # in bytes, as in Go's armor reader and CLI. Pasted text around the block
    # is rejected outright.
    MAX_WHITESPACE = 1024

    # Streams the armored form of input into output.
    # Reads one 64-column line worth of input at a time, so peak memory does not
    # grow with the payload.
    def self.encode(input : IO, output : IO) : Nil
      writer = Writer.new(output)
      buffer = Bytes.new(8192)
      while (read = input.read(buffer)) > 0
        writer.write(buffer[0, read])
      end
      writer.finish
    end

    # Upper estimate of the armored text size for `size` input bytes, in Int64.
    def self.encoded_size_estimate(size : Int) : Int64
      size.to_i64 * 4 // 3 * 65 // 64 + 2048
    end

    def self.encode(data : Bytes) : Bytes
      # Every line is 64 columns plus its newline, so the text is 65/64 of the
      # base64 length. Underestimating here makes IO::Memory double once and
      # copy the whole output.
      output = IO::Memory.new(Age.buffer_capacity(encoded_size_estimate(data.size)))
      encode(IO::Memory.new(data), output)
      output.to_slice
    end

    # Wraps io so the caller reads binary age bytes whether io holds armored text
    # or a binary age file. Mirrors the age CLI's detection: the stream counts as
    # armored when at most MAX_WHITESPACE whitespace bytes are followed by the
    # BEGIN marker (the CLI peeks `1024 + len(Header)` bytes and trims
    # whitespace). The scan stops at the first byte that rules armor out, so the
    # version line of a binary age file ends it at once and no binary payload is
    # ever buffered ahead of the decision.
    def self.detect(io : IO) : IO
      peeked = IO::Memory.new
      buffer = Bytes.new(BEGIN_MARKER.bytesize + 1)
      marker = BEGIN_MARKER.to_slice
      whitespace = 0

      loop do
        read = io.read(buffer)
        break if read == 0

        peeked.write(buffer[0, read])
        rest = peeked.to_slice[whitespace..]
        while (size = whitespace_size(rest)) > 0
          whitespace += size
          rest = rest[size..]
        end
        break if whitespace > MAX_WHITESPACE
        # A read can end inside a multi-byte space, so wait for the rest of it.
        next if rest.empty? || rest.size < space_width(rest[0])

        count = Math.min(rest.size, marker.size)
        break unless rest[0, count] == marker[0, count]
        return Reader.new(PrependIO.new(peeked.to_slice, io, peeked)) if count == marker.size
      end

      PrependIO.new(peeked.to_slice, io, peeked)
    end

    # Whether *bytes* is empty or only whitespace, by the definition Go's
    # `bytes.TrimSpace` uses: the Unicode White_Space characters in UTF-8.
    # :nodoc:
    def self.whitespace?(bytes : Bytes) : Bool
      while (size = whitespace_size(bytes)) > 0
        bytes = bytes[size..]
      end
      bytes.empty?
    end

    # Size of the whitespace character *bytes* starts with, or 0.
    private def self.whitespace_size(bytes : Bytes) : Int32
      return 0 if bytes.empty?
      width = space_width(bytes[0])
      return 0 if bytes.size < width

      space = case width
              when 1 then bytes[0] == 0x20_u8 || 0x09_u8 <= bytes[0] <= 0x0d_u8
              when 2 then bytes[1] == 0x85_u8 || bytes[1] == 0xa0_u8
              else        wide_space?(bytes)
              end
      space ? width : 0
    end

    # Bytes in a whitespace character with this first byte. No other first byte
    # above ASCII starts one.
    private def self.space_width(first : UInt8) : Int32
      case first
      when 0xc2_u8                   then 2
      when 0xe1_u8, 0xe2_u8, 0xe3_u8 then 3
      else                                1
      end
    end

    # U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000.
    private def self.wide_space?(bytes : Bytes) : Bool
      last = bytes[2]
      case {bytes[0], bytes[1]}
      when {0xe1_u8, 0x9a_u8}, {0xe3_u8, 0x80_u8}
        last == 0x80_u8
      when {0xe2_u8, 0x80_u8}
        0x80_u8 <= last <= 0x8a_u8 || last == 0xa8_u8 || last == 0xa9_u8 || last == 0xaf_u8
      when {0xe2_u8, 0x81_u8}
        last == 0x9f_u8
      else
        false
      end
    end

    # Wraps an output stream so that everything written to it is armored.
    # Three-byte groups are base64 aligned, so 48 input bytes fill one line and
    # a chunk boundary never needs padding mid-stream. Call `finish` to flush
    # the trailing partial line and the END marker; closing the writer does the
    # same without closing the wrapped stream, which the caller owns.
    class Writer < IO
      # Whole encoded lines are staged here, so a payload costs one write per
      # staging buffer instead of one write per 48 bytes.
      STAGING_SIZE = 8192

      def initialize(@io : IO)
        @buffer = Bytes.new(CHUNK_SIZE)
        @filled = 0
        @staging = Bytes.new(STAGING_SIZE)
        @staged = 0
        @finished = false
        @io.puts BEGIN_MARKER
      end

      def write(slice : Bytes) : Nil
        raise IO::Error.new "Can't write to a closed Age::Armor::Writer" if @finished

        offset = 0
        # Top up a line left over from the previous call first.
        if @filled > 0
          take = Math.min(CHUNK_SIZE - @filled, slice.size)
          slice[0, take].copy_to(@buffer + @filled)
          @filled += take
          offset = take
          return if @filled < CHUNK_SIZE
          encode_line(@buffer)
          @filled = 0
        end

        # Whole lines are encoded straight out of the caller's slice.
        while slice.size - offset >= CHUNK_SIZE
          encode_line(slice[offset, CHUNK_SIZE])
          offset += CHUNK_SIZE
        end

        if offset < slice.size
          slice[offset, slice.size - offset].copy_to(@buffer)
          @filled = slice.size - offset
        end
        nil
      end

      private def encode_line(bytes : Bytes) : Nil
        @staged = Base64Codec.encode_groups(bytes, @staging, @staged)
        @staging[@staged] = 0x0a_u8
        @staged += 1
        flush_staging if STAGING_SIZE - @staged < LINE_WIDTH + 1
      end

      def read(slice : Bytes) : NoReturn
        raise IO::Error.new "Can't read from Age::Armor::Writer"
      end

      # Writes the trailing partial line and the END marker. Idempotent.
      def finish : Nil
        return if @finished

        if @filled > 0
          @staged = Base64Codec.encode_padded(@buffer[0, @filled], @staging, @staged)
          @staging[@staged] = 0x0a_u8
          @staged += 1
          @filled = 0
        end
        flush_staging
        @io.puts END_MARKER
        @finished = true
      end

      def close : Nil
        finish
      end

      def closed? : Bool
        @finished
      end

      # Pushes every complete line staged so far to the wrapped IO. The partial
      # (under 48 bytes) input line stays buffered, since padding mid-stream
      # would corrupt the output; `finish` flushes it.
      def flush : Nil
        flush_staging
        @io.flush
      end

      private def flush_staging : Nil
        return if @staged == 0
        @io.write(@staging[0, @staged])
        @staged = 0
      end
    end

    # Decodes armored text into the age file bytes it wraps, as strictly as Go's
    # armor reader: the BEGIN and END lines must match the markers exactly (one
    # trailing `\r` allowed for CRLF), body lines are non-empty, at most 64
    # columns and strict canonical base64, and a line decoding to fewer than 48
    # bytes must be followed directly by the END marker. Only whitespace
    # (Unicode, as in Go) is allowed before the BEGIN marker and after the END
    # marker. Consecutive
    # canonical body lines are decoded in one call, so a payload costs one
    # decoder call per 12 KiB of body instead of one per 48 decoded bytes, and
    # only one such group is held at a time, so memory stays bounded regardless
    # of the sizes the caller reads with.
    class Reader < IO
      # Holds ~250 body lines, so one decoder call covers 12 KiB of output.
      INPUT_SIZE = 16_384

      # The widest piece of a body line the parser looks at: 64 columns plus
      # one CR and one LF, so a CRLF line still arrives as a single piece.
      MAX_PIECE = LINE_WIDTH + 2

      # Cap on one line read before the BEGIN marker, matching the bufio buffer
      # Go's reader uses there.
      LEADING_LINE_LIMIT = 4096

      @pending : Bytes
      @pending_pos : Int32
      @tail : Bytes?
      @done : Bool
      @drain : Bool

      @input : Bytes
      @input_pos : Int32
      @input_len : Int32
      @eof : Bool
      @failure : Age::Error?

      @piece_start : Int32
      @piece_canonical : Bool

      def initialize(@io : IO)
        @pending = Bytes.empty
        @pending_pos = 0
        @tail = nil
        @done = false
        @drain = false
        @input = Bytes.new(INPUT_SIZE)
        @input_pos = 0
        @input_len = 0
        @eof = false
        @failure = nil
        @piece_start = 0
        @piece_canonical = false
        expect_begin_marker
      end

      def read(slice : Bytes) : Int32
        return 0 if slice.empty?

        total = 0
        while total < slice.size
          if @pending_pos == @pending.size
            break if @done
            next_pending
            break if @pending_pos == @pending.size
          end

          count = Math.min(slice.size - total, @pending.size - @pending_pos)
          @pending[@pending_pos, count].copy_to(slice + total)
          @pending_pos += count
          total += count
        end
        total
      end

      def write(slice : Bytes) : NoReturn
        raise IO::Error.new "Can't write to Age::Armor::Reader"
      end

      # Exposing the decoded line lets IO#gets take its byte-oriented path; the
      # fallback path decodes chars and rejects binary content.
      def peek : Bytes?
        if @pending_pos == @pending.size
          return if @done
          next_pending
          return if @pending_pos == @pending.size
        end
        @pending[@pending_pos..]
      end

      # Only whitespace may precede the BEGIN marker, counted with its newline
      # and capped at MAX_WHITESPACE bytes as in Go. The first line with any
      # content must be the marker itself, so pasted text around the block is
      # rejected; callers that want to clean up pasted text do it before calling
      # `decrypt`. This runs before any body byte is buffered, so whole lines
      # can be read through IO#gets without losing any of them.
      private def expect_begin_marker : Nil
        whitespace = 0
        loop do
          raw = @io.gets('\n', limit: LEADING_LINE_LIMIT, chomp: true)
          raise Age::Error.new("Invalid age armor: unexpected EOF") if raw.nil?

          if Armor.whitespace?(raw.to_slice)
            whitespace += raw.bytesize + 1
            raise Age::Error.new("Invalid age armor: too much leading whitespace") if whitespace > MAX_WHITESPACE
            next
          end

          raise Age::Error.new("Invalid age armor: invalid first line") unless raw == BEGIN_MARKER
          return
        end
      end

      # Fills @pending with the next run of body bytes. A failure is sticky, as
      # in Go: a caller that rescues and reads again gets the same error, never
      # the lines after the bad one.
      private def next_pending : Nil
        if failure = @failure
          raise failure
        end
        begin
          fill_pending
        rescue ex : Age::Error
          @failure = ex
          raise ex
        end
      end

      private def fill_pending : Nil
        if tail = @tail
          @tail = nil
          @pending = tail
          @pending_pos = 0
          return
        end

        if @drain
          drain_trailing
          return
        end

        # The run is the bytes of consecutive canonical lines, newlines and all.
        # The decoder skips embedded newlines, so they can stay where they are
        # and the lines never have to be packed into a second buffer.
        run_start = 0
        run_len = 0

        loop do
          line = take_piece

          if line.nil?
            # Nothing complete is buffered. The run has to be handed back
            # before the buffers move, because it points into the input buffer.
            unless run_len == 0
              emit_run(run_start, run_len)
              return
            end
            raise Age::Error.new("Invalid age armor: unexpected EOF") if @eof
            refill
            next
          end

          if @piece_canonical
            run_start = @piece_start if run_len == 0
            run_len = @input_pos - run_start
            next
          end

          parse_body_line(line, run_start, run_len)
          return
        end
      end

      # Handles one non-canonical body line: the END marker, a short closing
      # line, or a full line only the per-line path can decode (CRLF and the
      # like).
      private def parse_body_line(line : Bytes, run_start : Int32, run_len : Int32) : Nil
        line = chomp_cr(line)
        if String.new(line) == END_MARKER
          finish_body(run_start, run_len)
          return
        end

        raise Age::Error.new("Invalid age armor: empty line in armored data") if line.empty?
        raise Age::Error.new("Invalid age armor: column limit exceeded") if line.size > LINE_WIDTH
        raise Age::Error.new("Invalid age armor: unexpected newline character") if line.includes?(0x0d_u8)

        decoded = decode(String.new(line))
        if decoded.size < CHUNK_SIZE
          # A short closing line ends the body, and the END marker must follow
          # it directly, exactly as Go's reader requires. The run is decoded
          # out of the input buffer first, because looking for the closing
          # line may refill the buffer and move the run bytes away, and
          # nothing is queued before the check passes, so a bad closing line
          # hands out no bytes at all.
          run = run_len > 0 ? decode_run(run_start, run_len) : nil
          require_end_marker
          @drain = true
          @tail = run ? decoded : nil
          @pending = run || decoded
          @pending_pos = 0
          return
        end

        queue_line(decoded, run_start, run_len)
      end

      # Whether the 64 columns at *pointer* are all base64 characters. Such a
      # line with its newline still in the buffer is canonical and joins a run.
      # Anything else (a short final line, CRLF, padding) takes the per-line path.
      #
      # All 64 columns are checked against the standard alphabet, because the
      # stdlib decoder the run goes to is lenient: it also takes the URL-safe
      # '-' and '_', and skips a CR between groups, all of which Go rejects.
      # The check accumulates instead of exiting early so it vectorises.
      private def canonical_line?(pointer : Pointer(UInt8)) : Bool
        # Counted in UInt8 lanes, and 64 columns cannot overflow one, so LLVM
        # turns the loop into a few vector compares.
        valid = 0_u8
        index = 0
        while index < LINE_WIDTH
          valid &+= base64_char?(pointer[index]).to_unsafe.to_u8!
          index &+= 1
        end
        valid == LINE_WIDTH
      end

      # The END marker closes the body. Go's reader checks and consumes the
      # trailing bytes here (up to 1 KiB past the END line), but only after the
      # decoded body bytes have been handed out.
      private def finish_body(run_start : Int32, run_len : Int32)
        if run_len > 0
          @drain = true
          emit_run(run_start, run_len)
        else
          drain_trailing
        end
      end

      # The line after a short closing line must be the END marker itself.
      private def require_end_marker : Nil
        loop do
          line = take_piece
          if line.nil?
            raise Age::Error.new("Invalid age armor: unexpected EOF") if @eof
            refill
            next
          end
          raise Age::Error.new("Invalid age armor: invalid closing line") unless String.new(chomp_cr(line)) == END_MARKER
          return
        end
      end

      # Queues the run decoded so far and keeps this line for the next read.
      private def queue_line(decoded : Bytes, run_start : Int32, run_len : Int32)
        if run_len > 0
          @tail = decoded
          emit_run(run_start, run_len)
        else
          @pending = decoded
          @pending_pos = 0
        end
      end

      private def emit_run(start : Int32, length : Int32)
        @pending = decode_run(start, length)
        @pending_pos = 0
      end

      private def decode_run(start : Int32, length : Int32) : Bytes
        Base64.decode(@input[start, length])
      rescue Base64::Error
        raise Age::Error.new("Invalid age armor: invalid base64 in body")
      end

      # Reads at most MAX_WHITESPACE bytes past the END marker and requires them
      # to be whitespace, like Go ("trailing data after armored file" /
      # "too much trailing whitespace"). The bytes are consumed, so the caller
      # cannot keep reading the wrapped stream after the block; Go's reader
      # over-reads the same way, through its bufio buffer.
      private def drain_trailing : Nil
        tail = Bytes.new(MAX_WHITESPACE)
        total = 0

        # The refill may already hold bytes that arrived past the END marker.
        while @input_pos < @input_len && total < MAX_WHITESPACE
          tail[total] = @input[@input_pos]
          @input_pos += 1
          total += 1
        end

        while total < MAX_WHITESPACE
          read = @io.read(tail[total, MAX_WHITESPACE - total])
          break if read == 0
          total += read
        end

        unless Armor.whitespace?(tail[0, total])
          raise Age::Error.new("Invalid age armor: trailing data after armored file")
        end
        raise Age::Error.new("Invalid age armor: too much trailing whitespace") if total == MAX_WHITESPACE

        @done = true
      end

      # The next newline-terminated piece of the body, as a view into the input
      # buffer, or nil when no complete piece is buffered. A piece is at most
      # MAX_PIECE bytes, so a longer line reaches the caller in pieces and fails
      # its width check, exactly as an IO#gets based reader would have it.
      private def take_piece : Bytes?
        return if @input_pos >= @input_len

        pointer = @input.to_unsafe
        start = @input_pos

        @piece_start = start

        # The common case, a canonical line of exactly 64 columns, needs no
        # scan for its newline. A newline at offset 64 is not enough to
        # recognise it: a shorter line followed by blank lines has one there
        # too, so the columns have to be checked before the piece is taken.
        @piece_canonical = start + LINE_WIDTH + 1 <= @input_len &&
                           pointer[start + LINE_WIDTH] == 0x0a_u8 &&
                           canonical_line?(pointer + start)
        if @piece_canonical
          @input_pos = start + LINE_WIDTH + 1
          return @input[start, LINE_WIDTH]
        end

        limit = start + MAX_PIECE
        limit = @input_len if limit > @input_len
        index = start
        while index < limit && pointer[index] != 0x0a_u8
          index += 1
        end

        if index < limit
          piece = @input[start, index - start]
          @input_pos = index + 1
          return piece
        end

        if limit - start == MAX_PIECE
          @input_pos = limit
          return @input[start, MAX_PIECE]
        end

        return unless @eof

        # End of input: the unterminated remainder is the last piece.
        @input_pos = @input_len
        @input[start, @input_len - start]
      end

      # Moves the unterminated tail to the front and reads on behind it.
      private def refill
        if @input_pos >= @input_len
          @input_pos = 0
          @input_len = 0
        else
          available = @input_len - @input_pos
          available.times { |offset| @input[offset] = @input[@input_pos + offset] }
          @input_pos = 0
          @input_len = available
        end

        read = @io.read(@input[@input_len..])
        if read == 0
          @eof = true
          return
        end
        @input_len += read
      end

      # One trailing `\r` is allowed, since CRLF line endings are a MAY that
      # both Go and this reader accept.
      private def chomp_cr(line : Bytes) : Bytes
        line.size > 0 && line[-1] == 0x0d_u8 ? line[0, line.size - 1] : line
      end

      # Wrapping subtraction turns each range test into one comparison, and `|`
      # on Bool does not short-circuit, so there is no branch per byte.
      @[AlwaysInline]
      private def base64_char?(byte : UInt8) : Bool
        (((byte | 0x20_u8) &- 0x61_u8) < 26_u8) | ((byte &- 0x30_u8) < 10_u8) |
          (byte == 0x2b_u8) | (byte == 0x2f_u8)
      end

      # Strict RFC 7468 base64 for one body line: a multiple of 4 columns with
      # padding only at the end, and canonical. Decoding and re-encoding with
      # padding must give back the exact line, the same round trip
      # Format.b64_decode enforces for the unpadded header encoding, so
      # missing padding and non-zero unused trailing bits are rejected the way
      # the age CLI rejects them.
      private def decode(line : String) : Bytes
        decoded = Base64.decode(line)
        unless Base64.strict_encode(decoded) == line
          raise Age::Error.new("Invalid age armor: invalid base64 in body")
        end
        decoded
      rescue Base64::Error
        raise Age::Error.new("Invalid age armor: invalid base64 in body")
      end
    end

    # Replays bytes already consumed from the wrapped IO, then reads on from it,
    # so a peeked stream can be parsed unchanged and without copying the rest.
    # The owner reference keeps the memory the prefix points into alive.
    private class PrependIO < IO
      @pos : Int32

      def initialize(@prefix : Bytes, @io : IO, @owner : IO::Memory? = nil)
        @pos = 0
      end

      def read(slice : Bytes) : Int32
        return 0 if slice.empty?

        if @pos < @prefix.size
          count = Math.min(slice.size, @prefix.size - @pos)
          @prefix[@pos, count].copy_to(slice)
          @pos += count
          count
        else
          @io.read(slice)
        end
      end

      # Lets IO#gets take its byte-oriented path instead of decoding chars, which
      # would reject replayed bytes that are not valid UTF-8.
      def peek : Bytes?
        @pos < @prefix.size ? @prefix[@pos..] : @io.peek
      end

      def write(slice : Bytes) : NoReturn
        raise IO::Error.new "Can't write to Age::Armor::PrependIO"
      end
    end
  end
end
