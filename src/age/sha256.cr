# Pure Crystal SHA-256 implementation per FIPS 180-4.
#
# The core is `Context`, a streaming state machine that buffers at most one
# 64-byte block. `SHA256.digest` is a thin one-shot wrapper around it, so the
# message is compressed in place out of the caller's slice and never copied.

module Age
  module SHA256
    DIGEST_SIZE = 32
    BLOCK_SIZE  = 64
    # Largest tail needed by padding: the final partial block plus one full
    # block for the case where the length field does not fit in the first, so
    # two blocks (2 * BLOCK_SIZE).
    PAD_SIZE = 128

    K = StaticArray[
      0x428a2f98_u32, 0x71374491_u32, 0xb5c0fbcf_u32, 0xe9b5dba5_u32,
      0x3956c25b_u32, 0x59f111f1_u32, 0x923f82a4_u32, 0xab1c5ed5_u32,
      0xd807aa98_u32, 0x12835b01_u32, 0x243185be_u32, 0x550c7dc3_u32,
      0x72be5d74_u32, 0x80deb1fe_u32, 0x9bdc06a7_u32, 0xc19bf174_u32,
      0xe49b69c1_u32, 0xefbe4786_u32, 0x0fc19dc6_u32, 0x240ca1cc_u32,
      0x2de92c6f_u32, 0x4a7484aa_u32, 0x5cb0a9dc_u32, 0x76f988da_u32,
      0x983e5152_u32, 0xa831c66d_u32, 0xb00327c8_u32, 0xbf597fc7_u32,
      0xc6e00bf3_u32, 0xd5a79147_u32, 0x06ca6351_u32, 0x14292967_u32,
      0x27b70a85_u32, 0x2e1b2138_u32, 0x4d2c6dfc_u32, 0x53380d13_u32,
      0x650a7354_u32, 0x766a0abb_u32, 0x81c2c92e_u32, 0x92722c85_u32,
      0xa2bfe8a1_u32, 0xa81a664b_u32, 0xc24b8b70_u32, 0xc76c51a3_u32,
      0xd192e819_u32, 0xd6990624_u32, 0xf40e3585_u32, 0x106aa070_u32,
      0x19a4c116_u32, 0x1e376c08_u32, 0x2748774c_u32, 0x34b0bcb5_u32,
      0x391c0cb3_u32, 0x4ed8aa4a_u32, 0x5b9cca4f_u32, 0x682e6ff3_u32,
      0x748f82ee_u32, 0x78a5636f_u32, 0x84c87814_u32, 0x8cc70208_u32,
      0x90befffa_u32, 0xa4506ceb_u32, 0xbef9a3f7_u32, 0xc67178f2_u32,
    ]

    # Initial hash values: the first 32 bits of the fractional parts of the
    # square roots of the first eight primes.
    H_INIT = StaticArray[
      0x6a09e667_u32, 0xbb67ae85_u32, 0x3c6ef372_u32, 0xa54ff53a_u32,
      0x510e527f_u32, 0x9b05688c_u32, 0x1f83d9ab_u32, 0x5be0cd19_u32,
    ]

    # Streaming SHA-256 state. Push message bytes with `#update` as they become
    # available and read the digest with `#final`; nothing larger than a single
    # block is ever buffered. Call `#reset` to reuse the instance.
    class Context
      @state : StaticArray(UInt32, 8)
      @block : StaticArray(UInt8, BLOCK_SIZE)
      @block_len : Int32
      @total_bytes : UInt64
      # Message schedule scratch. It starts as a copy of the block being hashed
      # (an HMAC key pad, a key seed), so it lives here, where `#wipe` reaches
      # it, and not on the stack.
      @schedule : StaticArray(UInt32, 64)

      def initialize
        @state = H_INIT
        @block = uninitialized StaticArray(UInt8, BLOCK_SIZE)
        @block_len = 0
        @total_bytes = 0_u64
        @schedule = uninitialized StaticArray(UInt32, 64)
      end

      # Return the context to its freshly constructed state, or to a saved
      # chaining value with *total_bytes* already absorbed, which lets a caller
      # that hashes the same prefix repeatedly (HMAC's two pads) pay for that
      # prefix once.
      def reset : Nil
        @state = H_INIT
        @block_len = 0
        @total_bytes = 0_u64
      end

      def state : StaticArray(UInt32, 8)
        @state
      end

      # Overwrite the chaining value and the buffered block with zeros, for a
      # context that absorbed secret data (an HMAC pad or message). The context
      # is not usable afterwards without `#reset` or `#load_state`. Idempotent
      # and allocation free.
      def wipe : Nil
        Secure.zeroize(@state.to_slice)
        Secure.zeroize(@block.to_slice)
        Secure.zeroize(@schedule.to_slice)
        @block_len = 0
        @total_bytes = 0_u64
      end

      def load_state(state : StaticArray(UInt32, 8), total_bytes : UInt64) : Nil
        @state = state
        @block_len = 0
        @total_bytes = total_bytes
      end

      def update(data : Bytes) : Nil
        @total_bytes &+= data.size.to_u64
        pos = 0

        # Top up a half-filled block first.
        if @block_len > 0
          take = Math.min(BLOCK_SIZE - @block_len, data.size)
          data[0, take].copy_to(@block.to_slice + @block_len)
          @block_len += take
          pos += take
          if @block_len == BLOCK_SIZE
            compress(@block.to_slice)
            @block_len = 0
          end
        end

        # Whole blocks are compressed straight out of the caller's slice.
        while data.size - pos >= BLOCK_SIZE
          compress(data[pos, BLOCK_SIZE])
          pos += BLOCK_SIZE
        end

        # Whatever is left over is shorter than a block, so it is copied once
        # into the fixed buffer and completed by the next update or by #final.
        if pos < data.size
          data[pos, data.size - pos].copy_to(@block.to_slice)
          @block_len = data.size - pos
        end
      end

      def update(byte : UInt8) : Nil
        @total_bytes &+= 1

        @block[@block_len] = byte
        @block_len += 1
        if @block_len == BLOCK_SIZE
          compress(@block.to_slice)
          @block_len = 0
        end
      end

      def final : Bytes
        digest = Bytes.new(DIGEST_SIZE)
        final(digest)
        digest
      end

      # Write the digest into *dst*, which must be at least `DIGEST_SIZE`
      # bytes. The context is left finalized; call `#reset` before reusing it.
      def final(dst : Bytes) : Nil
        raise IndexError.new if dst.size < DIGEST_SIZE

        # Padding: 0x80, enough zeros to reach 56 mod 64, then the message
        # length in bits as a big-endian 64-bit integer. A message that leaves
        # 56 to 63 bytes in the final block has no room for the length, so the
        # padding spills into a second block. Everything is written into a
        # fixed 128-byte tail, never into a growable buffer.
        tail = uninitialized StaticArray(UInt8, PAD_SIZE)
        @block.to_slice[0, @block_len].copy_to(tail.to_slice)

        tail_len = @block_len < 56 ? BLOCK_SIZE : PAD_SIZE
        (tail.to_unsafe + @block_len + 1).clear(tail_len - 8 - (@block_len + 1))
        tail[@block_len] = 0x80_u8

        bits = @total_bytes &* 8
        8.times do |i|
          tail[tail_len - 8 + i] = (bits >> (56 - 8 * i)).to_u8!
        end

        compress(tail.to_slice)
        compress(tail.to_slice + BLOCK_SIZE) if tail_len == PAD_SIZE
        # The tail holds the end of the message, which can be a whole short key.
        Secure.zeroize(tail.to_slice)

        8.times do |i|
          word = @state[i]
          offset = i * 4
          dst[offset] = (word >> 24).to_u8!
          dst[offset + 1] = (word >> 16).to_u8!
          dst[offset + 2] = (word >> 8).to_u8!
          dst[offset + 3] = word.to_u8!
        end
      end

      # Compress one 64-byte block into the running state.
      #
      # Allocation free: the message schedule is a fixed array in the context and the
      # working variables are plain locals, so nothing is heap allocated and no
      # UInt32 arithmetic goes through a bounds-checked Array.
      private def compress(block : Bytes) : Nil
        # Every one of the 64 schedule words is written before it is read, so
        # the buffer does not need to be zeroed first.
        w = @schedule.to_unsafe

        # The first 16 schedule words are the block read as big-endian 32-bit
        # integers; the remaining 48 are derived from them. Each word is four
        # unaligned byte reads, so no per-word branch is involved.
        bytes = block.to_unsafe
        16.times do |t|
          i = t * 4
          w[t] =
            (bytes[i].to_u32 << 24) |
              (bytes[i + 1].to_u32 << 16) |
              (bytes[i + 2].to_u32 << 8) |
              bytes[i + 3].to_u32
        end

        (16...64).each do |t|
          s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3)
          s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10)
          w[t] = w[t - 16] &+ s0 &+ w[t - 7] &+ s1
        end

        # Fold the round constants into the schedule: one vectorizable pass over
        # 64 words instead of a second table load inside every round.
        constants = K
        ku = constants.to_unsafe
        64.times { |t| w[t] &+= ku[t] }

        a = @state[0]
        b = @state[1]
        c = @state[2]
        d = @state[3]
        e = @state[4]
        f = @state[5]
        g = @state[6]
        h = @state[7]

        64.times do |t|
          s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)
          ch = (e & f) ^ (~e & g)
          temp1 = h &+ s1 &+ ch &+ w[t]
          s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)
          maj = (a & b) ^ (a & c) ^ (b & c)
          temp2 = s0 &+ maj

          h = g
          g = f
          f = e
          e = d &+ temp1
          d = c
          c = b
          b = a
          a = temp1 &+ temp2
        end

        @state[0] &+= a
        @state[1] &+= b
        @state[2] &+= c
        @state[3] &+= d
        @state[4] &+= e
        @state[5] &+= f
        @state[6] &+= g
        @state[7] &+= h
      end
    end

    # Compute the SHA-256 digest of *data*. Returns 32 bytes.
    def self.digest(data : Bytes) : Bytes
      context = Context.new
      begin
        context.update(data)
        context.final
      ensure
        context.wipe
      end
    end

    # Compute the SHA-256 digest of *data* into *dst*.
    def self.digest(data : Bytes, dst : Bytes) : Nil
      context = Context.new
      begin
        context.update(data)
        context.final(dst)
      ensure
        context.wipe
      end
    end
  end
end
