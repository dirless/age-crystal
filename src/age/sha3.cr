# Pure Crystal SHA-3 and SHAKE implementation per FIPS 202.
#
# The core is the Keccak-f[1600] permutation over a 5 x 5 array of 64-bit lanes,
# and `Sponge`, a streaming sponge that absorbs into that state and squeezes
# output out of it. Each of the four variants the shard needs (SHA3-256,
# SHA3-512, SHAKE128, SHAKE256) is a thin subclass that fixes the rate and the
# domain separation byte, so a caller can feed data in pieces and read the
# digest without the message being buffered.
#
# Rate and padding (FIPS 202 sections 6.1, 6.2 and 7.1):
#
#   SHA3-256  rate = 136 bytes, digest = 32 bytes, pad byte 0x06
#   SHA3-512  rate =  72 bytes, digest = 64 bytes, pad byte 0x06
#   SHAKE128  rate = 168 bytes, arbitrary output,  pad byte 0x1f
#   SHAKE256  rate = 136 bytes, arbitrary output,  pad byte 0x1f
#
# The pad byte is XORed into the first byte after the message, and 0x80 into
# the last byte of the block, which is the FIPS 202 pad10*1 rule with the
# domain separation bits folded in.
#
# ML-KEM (src/age/mlkem.cr) uses SHA3-256 as H, SHA3-512 as G, SHAKE256 as the
# PRF and J, and SHAKE128 as the XOF that expands the matrix seed.

module Age
  module SHA3
    # Keccak-f[1600] round constants: iota step, FIPS 202 section 3.2.5.
    # RC[i] is the bit sequence produced by the LFSR starting at rc(j) = 1.
    ROUND_CONSTANTS = StaticArray[
      0x0000000000000001_u64, 0x0000000000008082_u64,
      0x800000000000808a_u64, 0x8000000080008000_u64,
      0x000000000000808b_u64, 0x0000000080000001_u64,
      0x8000000080008081_u64, 0x8000000000008009_u64,
      0x000000000000008a_u64, 0x0000000000000088_u64,
      0x0000000080008009_u64, 0x000000008000000a_u64,
      0x000000008000808b_u64, 0x800000000000008b_u64,
      0x8000000000008089_u64, 0x8000000000008003_u64,
      0x8000000000008002_u64, 0x8000000000000080_u64,
      0x000000000000800a_u64, 0x800000008000000a_u64,
      0x8000000080008081_u64, 0x8000000000008080_u64,
      0x0000000080000001_u64, 0x8000000080008008_u64,
    ]

    # Rotation offsets for the rho step, indexed by the walk in `PI_LANES`.
    ROTATION_OFFSETS = StaticArray[
      1_u32, 3_u32, 6_u32, 10_u32, 15_u32, 21_u32, 28_u32, 36_u32,
      45_u32, 55_u32, 2_u32, 14_u32, 27_u32, 41_u32, 56_u32, 8_u32,
      25_u32, 43_u32, 62_u32, 18_u32, 39_u32, 61_u32, 20_u32, 44_u32,
    ]

    # Lanes visited by the combined rho and pi steps, in the order the
    # rotation offsets above apply to them.
    PI_LANES = StaticArray[
      10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
      15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ]

    # Widest rate of the four variants, and the size of the fixed absorption
    # buffer every context carries.
    MAX_RATE = 168

    # Streaming Keccak sponge. Feed the message with `#update`, then read output
    # with `#squeeze` (any length) or the fixed-size `#final` of a subclass.
    # Nothing is heap allocated after construction: the state and the partial
    # block live in the object.
    class Sponge
      getter rate : Int32

      @state : StaticArray(UInt64, 25)
      @block : StaticArray(UInt8, MAX_RATE)
      @block_len : Int32
      @domain : UInt8
      @squeezed : Bool
      @squeeze_offset : Int32

      def initialize(@rate : Int32, @domain : UInt8)
        @state = StaticArray(UInt64, 25).new(0_u64)
        @block = StaticArray(UInt8, MAX_RATE).new(0_u8)
        @block_len = 0
        @squeezed = false
        @squeeze_offset = 0
      end

      # Return the sponge to its freshly constructed state.
      def reset : Nil
        @state = StaticArray(UInt64, 25).new(0_u64)
        @block_len = 0
        @squeezed = false
        @squeeze_offset = 0
      end

      def update(data : Bytes) : Nil
        raise ArgumentError.new("SHA-3 context already finalized") if @squeezed
        pos = 0

        # Top up a half-filled block first.
        if @block_len > 0
          take = Math.min(@rate - @block_len, data.size)
          data[0, take].copy_to(@block.to_slice + @block_len)
          @block_len += take
          pos += take
          if @block_len == @rate
            absorb(@block.to_slice[0, @rate])
            @block_len = 0
          end
        end

        # Whole blocks are absorbed straight out of the caller's slice.
        while data.size - pos >= @rate
          absorb(data[pos, @rate])
          pos += @rate
        end

        if pos < data.size
          data[pos, data.size - pos].copy_to(@block.to_slice)
          @block_len = data.size - pos
        end
      end

      def update(byte : UInt8) : Nil
        raise ArgumentError.new("SHA-3 context already finalized") if @squeezed
        @block[@block_len] = byte
        @block_len += 1
        if @block_len == @rate
          absorb(@block.to_slice[0, @rate])
          @block_len = 0
        end
      end

      # Apply the padding and squeeze *dst.size* bytes of output into *dst*.
      # Repeated calls continue the same output stream, which is what an XOF
      # caller wants; a fixed-size variant only ever asks for one digest.
      def squeeze(dst : Bytes) : Nil
        pad unless @squeezed
        written = 0
        while written < dst.size
          if @squeeze_offset == @rate
            permute
            @squeeze_offset = 0
          end
          take = Math.min(@rate - @squeeze_offset, dst.size - written)
          copy_out(@squeeze_offset, dst[written, take])
          @squeeze_offset += take
          written += take
        end
      end

      def squeeze(length : Int32) : Bytes
        raise ArgumentError.new("output length must not be negative") if length < 0
        output = Bytes.new(length)
        squeeze(output)
        output
      end

      # Apply the FIPS 202 padding exactly once. The tail of the buffer is
      # cleared first because a streamed message can leave bytes from the
      # previous block there; only [0, block_len) is fresh input.
      private def pad : Nil
        (@block_len...@rate).each { |i| @block[i] = 0_u8 }
        @block[@block_len] = @domain
        @block[@rate - 1] ^= 0x80_u8
        absorb(@block.to_slice[0, @rate])
        @block_len = 0
        @squeezed = true
        @squeeze_offset = 0
      end

      # XOR one full rate-size block into the state and permute. Bytes are
      # packed into lanes little endian, as FIPS 202 section 3.1.2 requires,
      # so this is correct on any endianness.
      private def absorb(block : Bytes) : Nil
        off = 0
        lane = 0
        while off + 8 <= block.size
          @state[lane] ^= IO::ByteFormat::LittleEndian.decode(UInt64, block[off, 8])
          off += 8
          lane += 1
        end
        if off < block.size
          word = 0_u64
          (block.size - off).times { |i| word |= block[off + i].to_u64 << (8 * i) }
          @state[lane] ^= word
        end
        permute
      end

      # Copy *take* output bytes starting at *offset* inside the current block.
      private def copy_out(offset : Int32, dst : Bytes) : Nil
        pos = 0
        while pos < dst.size
          lane = (offset + pos) // 8
          lane_offset = (offset + pos) % 8
          word = @state[lane]
          take = Math.min(8 - lane_offset, dst.size - pos)
          take.times { |i| dst[pos + i] = (word >> (8 * (lane_offset + i))).to_u8! }
          pos += take
        end
      end

      # The Keccak-f[1600] permutation, FIPS 202 section 3.2: 24 rounds of
      # theta, rho, pi, chi and iota over the 25 lanes of the state.
      private def permute : Nil
        column = uninitialized UInt64[5]
        spare = uninitialized UInt64[5]

        24.times do |round|
          # Theta: parity of each column, then XOR the two neighbouring
          # parities back into every lane of the column.
          5.times do |x|
            column[x] = @state[x] ^ @state[x + 5] ^ @state[x + 10] ^ @state[x + 15] ^ @state[x + 20]
          end
          5.times do |x|
            d = column[(x + 4) % 5] ^ column[(x + 1) % 5].rotate_left(1)
            5.times { |y| @state[x + 5 * y] ^= d }
          end

          # Rho and pi walk the 24 non-origin lanes once, rotating each by its
          # own offset and writing it into the lane pi sends it to.
          carried = @state[1]
          24.times do |i|
            target = PI_LANES[i]
            next_lane = @state[target]
            @state[target] = carried.rotate_left(ROTATION_OFFSETS[i])
            carried = next_lane
          end

          # Chi: the only non-linear step, over each of the five rows.
          5.times do |y|
            base = 5 * y
            5.times { |x| spare[x] = @state[base + x] }
            5.times { |x| @state[base + x] ^= (~spare[(x + 1) % 5]) & spare[(x + 2) % 5] }
          end

          # Iota: break the symmetry between rounds.
          @state[0] ^= ROUND_CONSTANTS[round]
        end
      end
    end

    # SHA3-256, FIPS 202 section 6.1: 32-byte digest, rate 136, suffix 0x06.
    module SHA3256
      DIGEST_SIZE =      32
      RATE        =     136
      DOMAIN      = 0x06_u8

      class Context < Sponge
        def initialize
          super(RATE, DOMAIN)
        end

        def final : Bytes
          digest = Bytes.new(DIGEST_SIZE)
          final(digest)
          digest
        end

        # Write the digest into *dst*, which must be at least DIGEST_SIZE bytes.
        # The context is left finalized; call `#reset` before reusing it.
        def final(dst : Bytes) : Nil
          raise IndexError.new if dst.size < DIGEST_SIZE
          squeeze(dst[0, DIGEST_SIZE])
        end
      end

      def self.digest(data : Bytes) : Bytes
        context = Context.new
        context.update(data)
        context.final
      end

      def self.digest(data : Bytes, dst : Bytes) : Nil
        context = Context.new
        context.update(data)
        context.final(dst)
      end
    end

    # SHA3-512, FIPS 202 section 6.1: 64-byte digest, rate 72, suffix 0x06.
    module SHA3512
      DIGEST_SIZE =      64
      RATE        =      72
      DOMAIN      = 0x06_u8

      class Context < Sponge
        def initialize
          super(RATE, DOMAIN)
        end

        def final : Bytes
          digest = Bytes.new(DIGEST_SIZE)
          final(digest)
          digest
        end

        def final(dst : Bytes) : Nil
          raise IndexError.new if dst.size < DIGEST_SIZE
          squeeze(dst[0, DIGEST_SIZE])
        end
      end

      def self.digest(data : Bytes) : Bytes
        context = Context.new
        context.update(data)
        context.final
      end

      def self.digest(data : Bytes, dst : Bytes) : Nil
        context = Context.new
        context.update(data)
        context.final(dst)
      end
    end

    # SHAKE128, FIPS 202 section 6.2: extendable output, rate 168, suffix 0x1f.
    module SHAKE128
      RATE   =     168
      DOMAIN = 0x1F_u8

      class Context < Sponge
        def initialize
          super(RATE, DOMAIN)
        end
      end

      def self.digest(data : Bytes, length : Int32) : Bytes
        context = Context.new
        context.update(data)
        context.squeeze(length)
      end

      def self.digest(data : Bytes, dst : Bytes) : Nil
        context = Context.new
        context.update(data)
        context.squeeze(dst)
      end
    end

    # SHAKE256, FIPS 202 section 6.2: extendable output, rate 136, suffix 0x1f.
    module SHAKE256
      RATE   =     136
      DOMAIN = 0x1F_u8

      class Context < Sponge
        def initialize
          super(RATE, DOMAIN)
        end
      end

      def self.digest(data : Bytes, length : Int32) : Bytes
        context = Context.new
        context.update(data)
        context.squeeze(length)
      end

      def self.digest(data : Bytes, dst : Bytes) : Nil
        context = Context.new
        context.update(data)
        context.squeeze(dst)
      end
    end
  end
end
