require "./secure"

module Age
  # :nodoc:
  # Capacity for an in-memory buffer that will hold `size` bytes. A Bytes or
  # IO::Memory cannot exceed Int32::MAX, so a larger result is an Age::Error
  # instead of an Int32 overflow. Callers stream through the IO overloads for
  # payloads of that size.
  def self.buffer_capacity(size : Int) : Int32
    raise Error.new("Data too large to hold in memory (#{size} bytes); use the IO overloads") if size > Int32::MAX
    size.to_i32
  end

  # STREAM construction as used by the age encryption format.
  # Splits plaintext into 64 KiB chunks, each encrypted with ChaCha20-Poly1305.
  # The 12-byte per-chunk nonce is: 11-byte big-endian counter || last_flag (0x00 or 0x01).
  #
  # Every entry point streams: chunks are read, sealed and written one at a time,
  # so peak memory is two chunk buffers plus the tag, independent of payload size.
  module Stream
    CHUNK_SIZE        = 64 * 1024
    SEALED_CHUNK_SIZE = CHUNK_SIZE + ChaCha20Poly1305::TAG_SIZE
    NONCE_SIZE        = 16

    # Size of the payload this module produces for a plaintext of that size.
    # Computed in Int64 so sizes near 2 GiB cannot overflow; callers that must
    # allocate a Bytes use `Age.buffer_capacity` to bound it.
    def self.sealed_size(plaintext_size : Int) : Int64
      size = plaintext_size.to_i64
      full_chunks = size == 0 ? 0_i64 : (size - 1) // CHUNK_SIZE
      NONCE_SIZE.to_i64 + (full_chunks + 1) * ChaCha20Poly1305::TAG_SIZE + size
    end

    def self.encrypt(file_key : Bytes, plaintext : Bytes) : Bytes
      output = IO::Memory.new(Age.buffer_capacity(sealed_size(plaintext.size)))
      encrypt(file_key, IO::Memory.new(plaintext), output)
      output.to_slice
    end

    def self.encrypt(file_key : Bytes, input : IO, output : IO) : Nil
      nonce = Random::Secure.random_bytes(NONCE_SIZE)

      # Allocate every buffer before deriving the stream key: a failure here
      # leaves no derived key behind on the GC heap.
      # One byte past a full chunk is what tells the chunk is not the last one.
      plain = Bytes.new(CHUNK_SIZE + 1)
      sealed = Bytes.new(SEALED_CHUNK_SIZE)
      chunk_nonce = Bytes.new(12)
      stream_key = HKDF.sha256(file_key, nonce, "payload".to_slice, 32)
      counter = 0_i64
      filled = 0

      begin
        output.write(nonce)
        loop do
          filled += read_up_to(input, plain[filled, plain.size - filled])
          if filled > CHUNK_SIZE
            size = CHUNK_SIZE
            last = false
          else
            size = filled
            last = true
          end

          write_chunk_nonce(chunk_nonce, counter, last)
          ChaCha20Poly1305.encrypt(stream_key, chunk_nonce, plain[0, size], sealed[0, size + ChaCha20Poly1305::TAG_SIZE])
          output.write(sealed[0, size + ChaCha20Poly1305::TAG_SIZE])
          counter &+= 1
          break if last

          # Carry the lookahead byte into the next chunk after sealing this one.
          plain[0] = plain[CHUNK_SIZE]
          filled = 1
        end
      ensure
        # sealed only ever holds ciphertext; plain holds the caller's plaintext.
        Secure.zeroize(stream_key, plain)
      end
    end

    def self.decrypt(file_key : Bytes, ciphertext : Bytes) : Bytes
      output = IO::Memory.new(ciphertext.size)
      decrypt(file_key, IO::Memory.new(ciphertext), output)
      output.to_slice
    end

    def self.decrypt(file_key : Bytes, input : IO, output : IO) : Nil
      nonce = Bytes.new(NONCE_SIZE)
      raise Age::Error.new("STREAM ciphertext too short") unless read_up_to(input, nonce) == NONCE_SIZE

      # Allocate every buffer before deriving the stream key: a failure here
      # leaves no derived key behind on the GC heap.
      sealed = Bytes.new(SEALED_CHUNK_SIZE + 1)
      plain = Bytes.new(CHUNK_SIZE)
      chunk_nonce = Bytes.new(12)
      stream_key = HKDF.sha256(file_key, nonce, "payload".to_slice, 32)
      counter = 0_i64
      filled = 0

      begin
        loop do
          filled += read_up_to(input, sealed[filled, sealed.size - filled])
          if filled > SEALED_CHUNK_SIZE
            size = SEALED_CHUNK_SIZE
            last = false
          else
            size = filled
            last = true
          end

          plain_size = size - ChaCha20Poly1305::TAG_SIZE
          raise Age::Error.new("Decryption failed: stream authentication error") if plain_size < 0
          # The age spec allows an empty final chunk only when the whole payload
          # is empty. Accepting one after a full chunk would give the same
          # plaintext two valid encodings, so it is refused as Go refuses it.
          if plain_size == 0 && counter > 0
            raise Age::Error.new("Decryption failed: last chunk is empty")
          end

          write_chunk_nonce(chunk_nonce, counter, last)
          begin
            ChaCha20Poly1305.decrypt(stream_key, chunk_nonce, sealed[0, size], plain[0, plain_size])
          rescue Age::Error
            raise Age::Error.new("Decryption failed: stream authentication error")
          end

          output.write(plain[0, plain_size])
          counter &+= 1
          break if last

          # Carry the lookahead byte into the next chunk after opening this one.
          sealed[0] = sealed[SEALED_CHUNK_SIZE]
          filled = 1
        end
      ensure
        # plain can still hold output from a chunk that failed authentication.
        Secure.zeroize(stream_key, plain)
      end
    end

    # Fills buffer unless the stream ends first, so a short result means EOF.
    private def self.read_up_to(io : IO, buffer : Bytes) : Int32
      total = 0
      while total < buffer.size
        n = io.read(buffer[total, buffer.size - total])
        break if n <= 0
        total += n
      end
      total
    end

    # Builds a 12-byte chunk nonce in place: 11-byte big-endian counter || last_flag.
    private def self.write_chunk_nonce(nonce : Bytes, counter : Int64, last : Bool) : Nil
      # Bytes 0 to 2 stay zero: a 64-bit counter fits in bytes 3 to 10.
      nonce[3] = ((counter >> 56) & 0xff).to_u8
      nonce[4] = ((counter >> 48) & 0xff).to_u8
      nonce[5] = ((counter >> 40) & 0xff).to_u8
      nonce[6] = ((counter >> 32) & 0xff).to_u8
      nonce[7] = ((counter >> 24) & 0xff).to_u8
      nonce[8] = ((counter >> 16) & 0xff).to_u8
      nonce[9] = ((counter >> 8) & 0xff).to_u8
      nonce[10] = (counter & 0xff).to_u8
      nonce[11] = last ? 0x01_u8 : 0x00_u8
    end
  end
end
