# Pure Crystal HMAC-SHA256 per RFC 2104, built on Age::SHA256.
#
# Streaming: the inner hash absorbs the ipad and then the caller's slice
# directly, so neither the message nor a key || message concatenation is ever
# copied or buffered in full.

module Age
  module HMAC
    BLOCK_SIZE = 64
    # Same 32 bytes SHA-256 produces.
    DIGEST_SIZE = 32

    # HMAC-SHA256 with the key already folded into both padding states.
    class Context
      @inner : SHA256::Context
      @outer : SHA256::Context
      # The key padded to one block (or its digest when the key is longer),
      # kept so `#reset` can re-absorb both pads without the key being passed
      # in again.
      @padded_key : StaticArray(UInt8, BLOCK_SIZE)

      def initialize(key : Bytes)
        # RFC 2104 section 2: a key longer than the block is hashed first, a
        # shorter one is zero padded to the block size.
        @padded_key = StaticArray(UInt8, BLOCK_SIZE).new(0_u8)
        if key.size > BLOCK_SIZE
          SHA256.digest(key).copy_to(@padded_key.to_slice)
        else
          key.copy_to(@padded_key.to_slice)
        end

        @inner = SHA256::Context.new
        @outer = SHA256::Context.new
        reset
      end

      # Start a new MAC under the same key.
      def reset : Nil
        @inner.reset
        @outer.reset

        # HMAC(K, m) = H((K ^ opad) || H((K ^ ipad) || m))
        pad = StaticArray(UInt8, BLOCK_SIZE).new(0_u8)
        BLOCK_SIZE.times { |i| pad[i] = @padded_key[i] ^ 0x36_u8 }
        @inner.update(pad.to_slice)
        BLOCK_SIZE.times { |i| pad[i] = @padded_key[i] ^ 0x5c_u8 }
        @outer.update(pad.to_slice)
      end

      def update(data : Bytes) : Nil
        @inner.update(data)
      end

      def update(byte : UInt8) : Nil
        @inner.update(byte)
      end

      def final : Bytes
        digest = Bytes.new(DIGEST_SIZE)
        final(digest)
        digest
      end

      # Write the MAC into *dst*, which must be at least `DIGEST_SIZE` bytes.
      # The context is left finalized; call `#reset` to reuse it.
      def final(dst : Bytes) : Nil
        # The inner digest is handed to the outer hash without touching the
        # heap: it only ever lives in this stack buffer.
        inner_digest = StaticArray(UInt8, DIGEST_SIZE).new(0_u8)
        inner = inner_digest.to_slice
        @inner.final(inner)
        @outer.update(inner)
        @outer.final(dst)
      end
    end

    # Compute HMAC-SHA256 of *data* under *key*. Returns a 32-byte digest.
    def self.digest(key : Bytes, data : Bytes) : Bytes
      context = Context.new(key)
      context.update(data)
      context.final
    end
  end
end
