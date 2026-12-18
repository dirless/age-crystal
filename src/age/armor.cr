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

    # Cap on the text discarded while looking for the BEGIN marker, so hostile
    # input cannot make the reader buffer without bound.
    MAX_SKIPPED = 1 << 20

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
    # or a binary age file. Only the first non-blank line is inspected, and the
    # bytes consumed by that peek are pushed back rather than buffered whole.
    def self.detect(io : IO) : IO
      peeked = IO::Memory.new
      loop do
        line = io.gets('\n', limit: MAX_SKIPPED + 1, chomp: false)
        return PrependIO.new(peeked.to_slice, io, peeked) if line.nil?

        peeked << line
        stripped = line.strip
        # The reader re-finds the BEGIN line itself, so hand it everything we read.
        return Reader.new(PrependIO.new(peeked.to_slice, io, peeked)) if stripped.starts_with?(BEGIN_MARKER)
        # A binary age file starts with the version line, and stopping here is
        # what keeps a large binary payload from being buffered ahead of the
        # format decision. Pasted text has no such marker, so it is skipped.
        if stripped.starts_with?("age-encryption.org/")
          return PrependIO.new(peeked.to_slice, io, peeked)
        end
        raise Age::Error.new("Invalid age armor: too much leading text") if peeked.size > MAX_SKIPPED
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

    # Decodes armored text into the age file bytes it wraps.
    # Consecutive canonical body lines are decoded in one call, so a payload
    # costs one decoder call per 12 KiB of body instead of one per 48 decoded
    # bytes. Only one such group is held at a time, so memory stays bounded
    # regardless of the sizes the caller reads with.
    class Reader < IO
      # Holds ~250 body lines, so one decoder call covers 12 KiB of output.
      INPUT_SIZE = 16_384

      # The widest piece of a body line the parser looks at, matching the limit
      # an IO#gets based reader would have used.
      MAX_PIECE = LINE_WIDTH + 1

      @pending : Bytes
      @pending_pos : Int32
      @tail : Bytes?
      @done : Bool

      @input : Bytes
      @input_pos : Int32
      @input_len : Int32
      @eof : Bool

      @piece_start : Int32
      @piece_terminated : Bool

      def initialize(@io : IO)
        @pending = Bytes.empty
        @pending_pos = 0
        @tail = nil
        @done = false
        @input = Bytes.new(INPUT_SIZE)
        @input_pos = 0
        @input_len = 0
        @eof = false
        @piece_start = 0
        @piece_terminated = false
        skip_leading_lines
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

      # Tolerates text pasted around the armor, but caps how much is discarded.
      # This runs before any body byte is buffered, so it can still read whole
      # lines through IO#gets without losing any of them.
      private def skip_leading_lines
        skipped = 0
        loop do
          raw = @io.gets('\n', limit: MAX_SKIPPED + 1, chomp: true)
          raise Age::Error.new("Invalid age armor: missing begin marker") if raw.nil?
          return if raw.strip.starts_with?(BEGIN_MARKER)

          skipped += raw.bytesize + 1
          raise Age::Error.new("Invalid age armor: too much leading text") if skipped > MAX_SKIPPED
        end
      end

      # Fills @pending with the next run of body bytes.
      private def next_pending
        if tail = @tail
          @tail = nil
          @pending = tail
          @pending_pos = 0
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
            raise Age::Error.new("Invalid age armor: missing end marker") if @eof
            refill
            next
          end

          if canonical_line?(line)
            run_start = @piece_start if run_len == 0
            run_len = @input_pos - run_start
            next
          end

          stripped = String.new(line).strip
          next if stripped.empty?
          if stripped.starts_with?(END_MARKER)
            finish_body(run_start, run_len)
            return
          end
          if stripped.size > LINE_WIDTH
            raise Age::Error.new("Invalid age armor: body line wider than #{LINE_WIDTH} characters")
          end

          queue_line(decode(stripped), run_start, run_len)
          return
        end
      end

      # A canonical body line is exactly 64 base64 characters with its newline
      # still in the buffer. Anything else (a short final line, CRLF, padding,
      # surrounding whitespace) takes the per-line path.
      private def canonical_line?(line : Bytes) : Bool
        @piece_terminated && line.size == LINE_WIDTH &&
          base64_char?(line[0]) && base64_char?(line[LINE_WIDTH - 1])
      end

      # A body-less armor (as produced by encoding an empty payload) is a valid
      # empty stream here, which is also what the age CLI accepts.
      private def finish_body(run_start : Int32, run_len : Int32)
        @done = true
        if run_len > 0
          emit_run(run_start, run_len)
        else
          @pending = Bytes.empty
          @pending_pos = 0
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
        @pending = Base64.decode(@input[start, length])
        @pending_pos = 0
      rescue Base64::Error
        raise Age::Error.new("Invalid age armor: invalid base64 in body")
      end

      # The next newline-terminated piece of the body, as a view into the input
      # buffer, or nil when no complete piece is buffered. A piece is at most
      # MAX_PIECE bytes, so a longer line reaches the caller in pieces and fails
      # its width check, exactly as an IO#gets based reader would have it.
      private def take_piece : Bytes?
        return if @input_pos >= @input_len

        pointer = @input.to_unsafe
        start = @input_pos

        # One byte comparison recognises the common case, a line of exactly 64
        # characters, without scanning its 64 bytes.
        if start + MAX_PIECE <= @input_len && pointer[start + LINE_WIDTH] == 0x0a_u8
          @piece_start = start
          @piece_terminated = true
          @input_pos = start + MAX_PIECE
          return @input[start, LINE_WIDTH]
        end

        limit = start + MAX_PIECE
        limit = @input_len if limit > @input_len
        index = start
        while index < limit && pointer[index] != 0x0a_u8
          index += 1
        end

        @piece_start = start
        if index < limit
          @piece_terminated = true
          piece = @input[start, index - start]
          @input_pos = index + 1
          return piece
        end

        if limit - start == MAX_PIECE
          @piece_terminated = false
          @input_pos = limit
          return @input[start, MAX_PIECE]
        end

        return unless @eof

        # End of input: the unterminated remainder is the last piece.
        @piece_terminated = false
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

      private def base64_char?(byte : UInt8) : Bool
        (byte >= 0x41_u8 && byte <= 0x5a_u8) || (byte >= 0x61_u8 && byte <= 0x7a_u8) ||
          (byte >= 0x30_u8 && byte <= 0x39_u8) || byte == 0x2b_u8 || byte == 0x2f_u8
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
