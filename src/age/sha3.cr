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

require "./secure"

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

    # Lanes visited by the combined rho and pi steps, each paired with the
    # rotation offset that applies to it, in walk order. `permute` unrolls this
    # table at compile time, so it is the single source of truth for both steps
    # and no lane index or rotation offset reaches run time.
    PI_RHO = [
      [10, 1], [7, 3], [11, 6], [17, 10], [18, 15], [3, 21],
      [5, 28], [16, 36], [8, 45], [21, 55], [24, 2], [4, 14],
      [15, 27], [23, 41], [19, 56], [13, 8], [12, 25], [2, 43],
      [20, 62], [14, 18], [22, 39], [9, 61], [6, 20], [1, 44],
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

      # Zero the Keccak state and the partial block, then return to the freshly
      # constructed state. Use it on a context that absorbed secret input.
      def wipe : Nil
        Secure.zeroize(@state.to_slice)
        Secure.zeroize(@block.to_slice)
        reset
      end

      # True once output has been squeezed (padding applied).
      def finalized? : Bool
        @squeezed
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
        (@block.to_unsafe + @block_len).clear(@rate - @block_len)
        @block[@block_len] = @domain
        @block[@rate - 1] ^= 0x80_u8
        absorb(@block.to_slice[0, @rate])
        @block_len = 0
        @squeezed = true
        @squeeze_offset = 0
      end

      # XOR one full rate-size block into the state and permute. Bytes are
      # packed into lanes little endian, as FIPS 202 section 3.1.2 requires.
      private def absorb(block : Bytes) : Nil
        sp = @state.to_unsafe
        bp = block.to_unsafe
        lanes = block.size // 8
        lane = 0
        # Whole 64-bit lane reads are only defined when the block starts on an
        # 8-byte boundary: the internal buffer is a byte array, and a caller's
        # slice can start anywhere. The other branch assembles the same
        # little-endian value without assuming alignment.
        {% if flag?(:little_endian) %}
          if (bp.address & 7) == 0
            words = bp.as(UInt64*)
            while lane < lanes
              sp[lane] ^= words[lane]
              lane += 1
            end
          else
            while lane < lanes
              sp[lane] ^= lane_le(bp + lane * 8)
              lane += 1
            end
          end
        {% else %}
          while lane < lanes
            sp[lane] ^= lane_le(bp + lane * 8)
            lane += 1
          end
        {% end %}
        off = lanes * 8
        if off < block.size
          word = 0_u64
          (block.size - off).times { |i| word |= bp[off + i].to_u64 << (8 * i) }
          sp[lane] ^= word
        end
        permute
      end

      # One little-endian lane read from a possibly unaligned pointer.
      @[AlwaysInline]
      private def lane_le(p : Pointer(UInt8)) : UInt64
        p[0].to_u64 | p[1].to_u64 << 8 | p[2].to_u64 << 16 | p[3].to_u64 << 24 |
          p[4].to_u64 << 32 | p[5].to_u64 << 40 | p[6].to_u64 << 48 | p[7].to_u64 << 56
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
      #
      # Theta, the rho/pi walk and chi are unrolled from `PI_RHO` at compile
      # time, so every lane is a constant offset into the state and the inner
      # loop carries no modular index arithmetic.
      private def permute : Nil
        24.times do |round|
          # Theta: parity of each column, then XOR the two neighbouring
          # parities back into every lane of the column.
          {% for x in 0...5 %}
            c{{ x }} = @state[{{ x }}] ^ @state[{{ x + 5 }}] ^ @state[{{ x + 10 }}] ^ @state[{{ x + 15 }}] ^ @state[{{ x + 20 }}]
          {% end %}
          {% for x in 0...5 %}
            d = c{{ (x + 4) % 5 }} ^ c{{ (x + 1) % 5 }}.rotate_left(1)
            {% for y in 0...5 %}
              @state[{{ x + 5 * y }}] ^= d
            {% end %}
          {% end %}

          # Rho and pi walk the 24 non-origin lanes once, rotating each by its
          # own offset and writing it into the lane pi sends it to.
          carried = @state[1]
          {% for pair in PI_RHO %}
            {% lane = pair[0] %}
            {% rot = pair[1] %}
            next_lane = @state[{{ lane }}]
            @state[{{ lane }}] = carried.rotate_left({{ rot }})
            carried = next_lane
          {% end %}

          # Chi: the only non-linear step, over each of the five rows.
          {% for y in 0...5 %}
            {% base = 5 * y %}
            t0 = @state[{{ base }}]
            t1 = @state[{{ base + 1 }}]
            t2 = @state[{{ base + 2 }}]
            t3 = @state[{{ base + 3 }}]
            t4 = @state[{{ base + 4 }}]
            @state[{{ base }}] ^= (~t1) & t2
            @state[{{ base + 1 }}] ^= (~t2) & t3
            @state[{{ base + 2 }}] ^= (~t3) & t4
            @state[{{ base + 3 }}] ^= (~t4) & t0
            @state[{{ base + 4 }}] ^= (~t0) & t1
          {% end %}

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
          raise ArgumentError.new("SHA-3 context already finalized") if finalized?
          squeeze(dst[0, DIGEST_SIZE])
        end
      end

      def self.digest(data : Bytes) : Bytes
        context = Context.new
        begin
          context.update(data)
          context.final
        ensure
          context.wipe
        end
      end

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
          raise ArgumentError.new("SHA-3 context already finalized") if finalized?
          squeeze(dst[0, DIGEST_SIZE])
        end
      end

      def self.digest(data : Bytes) : Bytes
        context = Context.new
        begin
          context.update(data)
          context.final
        ensure
          context.wipe
        end
      end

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
        begin
          context.update(data)
          context.squeeze(length)
        ensure
          context.wipe
        end
      end

      def self.digest(data : Bytes, dst : Bytes) : Nil
        context = Context.new
        begin
          context.update(data)
          context.squeeze(dst)
        ensure
          context.wipe
        end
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
        begin
          context.update(data)
          context.squeeze(length)
        ensure
          context.wipe
        end
      end

      def self.digest(data : Bytes, dst : Bytes) : Nil
        context = Context.new
        begin
          context.update(data)
          context.squeeze(dst)
        ensure
          context.wipe
        end
      end
    end
  end
end
