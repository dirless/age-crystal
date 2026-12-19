# Pure Crystal SHA-512 implementation per FIPS 180-4.
#
# Only the plain hash is needed: an OpenSSH ed25519 private key stores a 32-byte
# seed and the X25519 scalar is the first half of SHA-512 over it. The shape
# follows `sha256.cr`: `Context` is a streaming state machine that buffers at
# most one 128-byte block, and `SHA512.digest` is a thin one-shot wrapper around
# it, so the message is compressed in place out of the caller's slice and never
# copied.

module Age
  module SHA512
    DIGEST_SIZE =  64
    BLOCK_SIZE  = 128
    # Largest tail needed by padding: the final partial block plus one full
    # block for the case where the 128-bit length field does not fit in the
    # first, so two blocks (2 * BLOCK_SIZE).
    PAD_SIZE = 256

    # First 64 bits of the fractional parts of the cube roots of the first 80
    # primes (FIPS 180-4 section 4.2.3).
    K = StaticArray[
      0x428a2f98d728ae22_u64, 0x7137449123ef65cd_u64,
      0xb5c0fbcfec4d3b2f_u64, 0xe9b5dba58189dbbc_u64,
      0x3956c25bf348b538_u64, 0x59f111f1b605d019_u64,
      0x923f82a4af194f9b_u64, 0xab1c5ed5da6d8118_u64,
      0xd807aa98a3030242_u64, 0x12835b0145706fbe_u64,
      0x243185be4ee4b28c_u64, 0x550c7dc3d5ffb4e2_u64,
      0x72be5d74f27b896f_u64, 0x80deb1fe3b1696b1_u64,
      0x9bdc06a725c71235_u64, 0xc19bf174cf692694_u64,
      0xe49b69c19ef14ad2_u64, 0xefbe4786384f25e3_u64,
      0x0fc19dc68b8cd5b5_u64, 0x240ca1cc77ac9c65_u64,
      0x2de92c6f592b0275_u64, 0x4a7484aa6ea6e483_u64,
      0x5cb0a9dcbd41fbd4_u64, 0x76f988da831153b5_u64,
      0x983e5152ee66dfab_u64, 0xa831c66d2db43210_u64,
      0xb00327c898fb213f_u64, 0xbf597fc7beef0ee4_u64,
      0xc6e00bf33da88fc2_u64, 0xd5a79147930aa725_u64,
      0x06ca6351e003826f_u64, 0x142929670a0e6e70_u64,
      0x27b70a8546d22ffc_u64, 0x2e1b21385c26c926_u64,
      0x4d2c6dfc5ac42aed_u64, 0x53380d139d95b3df_u64,
      0x650a73548baf63de_u64, 0x766a0abb3c77b2a8_u64,
      0x81c2c92e47edaee6_u64, 0x92722c851482353b_u64,
      0xa2bfe8a14cf10364_u64, 0xa81a664bbc423001_u64,
      0xc24b8b70d0f89791_u64, 0xc76c51a30654be30_u64,
      0xd192e819d6ef5218_u64, 0xd69906245565a910_u64,
      0xf40e35855771202a_u64, 0x106aa07032bbd1b8_u64,
      0x19a4c116b8d2d0c8_u64, 0x1e376c085141ab53_u64,
      0x2748774cdf8eeb99_u64, 0x34b0bcb5e19b48a8_u64,
      0x391c0cb3c5c95a63_u64, 0x4ed8aa4ae3418acb_u64,
      0x5b9cca4f7763e373_u64, 0x682e6ff3d6b2b8a3_u64,
      0x748f82ee5defb2fc_u64, 0x78a5636f43172f60_u64,
      0x84c87814a1f0ab72_u64, 0x8cc702081a6439ec_u64,
      0x90befffa23631e28_u64, 0xa4506cebde82bde9_u64,
      0xbef9a3f7b2c67915_u64, 0xc67178f2e372532b_u64,
      0xca273eceea26619c_u64, 0xd186b8c721c0c207_u64,
      0xeada7dd6cde0eb1e_u64, 0xf57d4f7fee6ed178_u64,
      0x06f067aa72176fba_u64, 0x0a637dc5a2c898a6_u64,
      0x113f9804bef90dae_u64, 0x1b710b35131c471b_u64,
      0x28db77f523047d84_u64, 0x32caab7b40c72493_u64,
      0x3c9ebe0a15c9bebc_u64, 0x431d67c49c100d4c_u64,
      0x4cc5d4becb3e42b6_u64, 0x597f299cfc657e2a_u64,
      0x5fcb6fab3ad6faec_u64, 0x6c44198c4a475817_u64,
    ]

    # Initial hash values: the first 64 bits of the fractional parts of the
    # square roots of the first eight primes (FIPS 180-4 section 5.3.5).
    H_INIT = StaticArray[
      0x6a09e667f3bcc908_u64, 0xbb67ae8584caa73b_u64,
      0x3c6ef372fe94f82b_u64, 0xa54ff53a5f1d36f1_u64,
      0x510e527fade682d1_u64, 0x9b05688c2b3e6c1f_u64,
      0x1f83d9abfb41bd6b_u64, 0x5be0cd19137e2179_u64,
    ]

    # Streaming SHA-512 state. Push message bytes with `#update` as they become
    # available and read the digest with `#final`; nothing larger than a single
    # block is ever buffered. Call `#reset` to reuse the instance.
    class Context
      @state : StaticArray(UInt64, 8)
      @block : StaticArray(UInt8, BLOCK_SIZE)
      @block_len : Int32
      @total_bytes : UInt64
      # Message schedule scratch. It starts as a copy of the block being hashed
      # (an HMAC key pad, a key seed), so it lives here, where `#wipe` reaches
      # it, and not on the stack.
      @schedule : StaticArray(UInt64, 80)

      def initialize
        @state = H_INIT
        @block = uninitialized StaticArray(UInt8, BLOCK_SIZE)
        @block_len = 0
        @total_bytes = 0_u64
        @schedule = uninitialized StaticArray(UInt64, 80)
      end

      # Return the context to its freshly constructed state.
      def reset : Nil
        @state = H_INIT
        @block_len = 0
        @total_bytes = 0_u64
      end

      # Overwrite the chaining value and the buffered block with zeros, for a
      # context that absorbed secret data (an ssh-ed25519 seed, for example).
      # The context is not usable afterwards without `#reset`. Idempotent and
      # allocation free.
      def wipe : Nil
        Secure.zeroize(@state.to_slice)
        Secure.zeroize(@block.to_slice)
        Secure.zeroize(@schedule.to_slice)
        @block_len = 0
        @total_bytes = 0_u64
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

        # Padding: 0x80, enough zeros to reach 112 mod 128, then the message
        # length in bits as a big-endian 128-bit integer. A message that leaves
        # 112 to 127 bytes in the final block has no room for the length, so the
        # padding spills into a second block. Everything is written into a fixed
        # 256-byte tail, never into a growable buffer.
        tail = uninitialized StaticArray(UInt8, PAD_SIZE)
        @block.to_slice[0, @block_len].copy_to(tail.to_slice)

        tail_len = @block_len < 112 ? BLOCK_SIZE : PAD_SIZE
        (tail.to_unsafe + @block_len + 1).clear(tail_len - 8 - (@block_len + 1))
        tail[@block_len] = 0x80_u8

        # The length field is 128 bits wide but the byte count is a UInt64, so
        # the upper eight bytes of the field stay zero and messages shorter than
        # 2^61 bytes are the supported range. The tradeoff is the same one
        # sha256.cr makes with its 64-bit field.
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
          offset = i * 8
          dst[offset] = (word >> 56).to_u8!
          dst[offset + 1] = (word >> 48).to_u8!
          dst[offset + 2] = (word >> 40).to_u8!
          dst[offset + 3] = (word >> 32).to_u8!
          dst[offset + 4] = (word >> 24).to_u8!
          dst[offset + 5] = (word >> 16).to_u8!
          dst[offset + 6] = (word >> 8).to_u8!
          dst[offset + 7] = word.to_u8!
        end
      end

      # Compress one 128-byte block into the running state.
      #
      # Allocation free: the message schedule is a fixed array in the context and the
      # working variables are plain locals, so nothing is heap allocated and no
      # UInt64 arithmetic goes through a bounds-checked Array.
      private def compress(block : Bytes) : Nil
        # Every one of the 80 schedule words is written before it is read, so
        # the buffer does not need to be zeroed first.
        w = @schedule.to_unsafe

        # The first 16 schedule words are the block read as big-endian 64-bit
        # integers; the remaining 64 are derived from them. Each word is eight
        # unaligned byte reads, so no per-word branch is involved.
        bytes = block.to_unsafe
        16.times do |t|
          i = t * 8
          w[t] =
            (bytes[i].to_u64 << 56) |
              (bytes[i + 1].to_u64 << 48) |
              (bytes[i + 2].to_u64 << 40) |
              (bytes[i + 3].to_u64 << 32) |
              (bytes[i + 4].to_u64 << 24) |
              (bytes[i + 5].to_u64 << 16) |
              (bytes[i + 6].to_u64 << 8) |
              bytes[i + 7].to_u64
        end

        (16...80).each do |t|
          s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7)
          s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6)
          w[t] = w[t - 16] &+ s0 &+ w[t - 7] &+ s1
        end

        # Fold the round constants into the schedule: one vectorizable pass over
        # 80 words instead of a second table load inside every round.
        constants = K
        ku = constants.to_unsafe
        80.times { |t| w[t] &+= ku[t] }

        a = @state[0]
        b = @state[1]
        c = @state[2]
        d = @state[3]
        e = @state[4]
        f = @state[5]
        g = @state[6]
        h = @state[7]

        80.times do |t|
          s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41)
          ch = (e & f) ^ (~e & g)
          temp1 = h &+ s1 &+ ch &+ w[t]
          s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39)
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

    # Compute the SHA-512 digest of *data*. Returns 64 bytes.
    def self.digest(data : Bytes) : Bytes
      context = Context.new
      begin
        context.update(data)
        context.final
      ensure
        context.wipe
      end
    end

    # Compute the SHA-512 digest of *data* into *dst*.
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
