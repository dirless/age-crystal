require "base64"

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

    def self.encode(data : Bytes) : Bytes
      output = IO::Memory.new(data.size * 4 // 3 + 2 * (LINE_WIDTH + 2))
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
        return PrependIO.new(peeked.to_slice.dup, io) if line.nil?

        peeked << line
        stripped = line.strip
        # The reader re-finds the BEGIN line itself, so hand it everything we read.
        return Reader.new(PrependIO.new(peeked.to_slice.dup, io)) if stripped.starts_with?(BEGIN_MARKER)
        # A binary age file starts with the version line, and stopping here is
        # what keeps a large binary payload from being buffered ahead of the
        # format decision. Pasted text has no such marker, so it is skipped.
        if stripped.starts_with?("age-encryption.org/")
          return PrependIO.new(peeked.to_slice.dup, io)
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
      def initialize(@io : IO)
        @buffer = Bytes.new(CHUNK_SIZE)
        @filled = 0
        @finished = false
        @io.puts BEGIN_MARKER
      end

      def write(slice : Bytes) : Nil
        raise IO::Error.new "Can't write to a closed Age::Armor::Writer" if @finished

        offset = 0
        while offset < slice.size
          take = Math.min(CHUNK_SIZE - @filled, slice.size - offset)
          slice[offset, take].copy_to(@buffer + @filled)
          @filled += take
          offset += take

          if @filled == CHUNK_SIZE
            @io.puts Base64.strict_encode(@buffer)
            @filled = 0
          end
        end
        nil
      end

      def read(slice : Bytes) : NoReturn
        raise IO::Error.new "Can't read from Age::Armor::Writer"
      end

      # Writes the trailing partial line and the END marker. Idempotent.
      def finish : Nil
        return if @finished

        @io.puts Base64.strict_encode(@buffer[0, @filled]) if @filled > 0
        @io.puts END_MARKER
        @filled = 0
        @finished = true
      end

      def close : Nil
        finish
      end

      def closed? : Bool
        @finished
      end

      def flush : Nil
        @io.flush
      end
    end

    # Decodes armored text into the age file bytes it wraps.
    # At most one decoded body line is held at a time, so memory stays O(line)
    # regardless of the sizes the caller reads with.
    class Reader < IO
      @pending : Bytes
      @pending_pos : Int32
      @done : Bool

      def initialize(@io : IO)
        @pending = Bytes.empty
        @pending_pos = 0
        @done = false
        skip_leading_lines
      end

      def read(slice : Bytes) : Int32
        return 0 if slice.empty?

        total = 0
        while total < slice.size
          if @pending_pos == @pending.size
            break if @done
            next_line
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
          next_line
          return if @pending_pos == @pending.size
        end
        @pending[@pending_pos..]
      end

      # Tolerates text pasted around the armor, but caps how much is discarded.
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

      private def next_line
        line = next_body_line
        unless line
          @done = true
          @pending = Bytes.empty
          @pending_pos = 0
          return
        end

        @pending = decode(line)
        @pending_pos = 0
      end

      # Returns the next base64 body line, or nil once the END marker is seen.
      private def next_body_line : String?
        loop do
          # The limit keeps a hostile line from being allocated in full.
          raw = @io.gets('\n', limit: LINE_WIDTH + 1, chomp: true)
          raise Age::Error.new("Invalid age armor: missing end marker") if raw.nil?

          line = raw.strip
          # A body-less armor (as produced by encoding an empty payload) is a
          # valid empty stream here, which is also what the age CLI accepts.
          return if line.starts_with?(END_MARKER)
          next if line.empty?
          if line.size > LINE_WIDTH
            raise Age::Error.new("Invalid age armor: body line wider than #{LINE_WIDTH} characters")
          end
          return line
        end
      end

      # Crystal's decoder already accepts unpadded input, so only the error needs
      # translating into the armor specific message.
      private def decode(line : String) : Bytes
        Base64.decode(line)
      rescue Base64::Error
        raise Age::Error.new("Invalid age armor: invalid base64 in body")
      end
    end

    # Replays bytes already consumed from the wrapped IO, then reads on from it,
    # so a peeked stream can be parsed unchanged and without copying the rest.
    private class PrependIO < IO
      @pos : Int32

      def initialize(@prefix : Bytes, @io : IO)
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
