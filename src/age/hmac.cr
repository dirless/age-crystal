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
      # Chaining values of the two padded keys, so `#reset` is a state restore
      # rather than two more SHA-256 compressions.
      @inner_prefix : StaticArray(UInt32, 8)
      @outer_prefix : StaticArray(UInt32, 8)

      def initialize(key : Bytes)
        # RFC 2104 section 2: a key longer than the block is hashed first, a
        # shorter one is zero padded to the block size.
        #
        # `padded_key` and `pad` hold the raw key (or its hash) and the pad
        # blocks derived from it, so both are wiped on the way out. They are
        # locals, so `to_slice` views the real stack storage.
        padded_key = StaticArray(UInt8, BLOCK_SIZE).new(0_u8)
        pad = StaticArray(UInt8, BLOCK_SIZE).new(0_u8)
        begin
          if key.size > BLOCK_SIZE
            hashed = SHA256.digest(key)
            begin
              hashed.copy_to(padded_key.to_slice)
            ensure
              Secure.zeroize(hashed)
            end
          else
            key.copy_to(padded_key.to_slice)
          end

          # HMAC(K, m) = H((K ^ opad) || H((K ^ ipad) || m)). Each pad is exactly
          # one block, so absorbing it here compresses it once and leaves the
          # chaining value this context starts every message from.
          BLOCK_SIZE.times { |i| pad[i] = padded_key[i] ^ 0x36_u8 }
          @inner = SHA256::Context.new
          @inner.update(pad.to_slice)
          @inner_prefix = @inner.state

          BLOCK_SIZE.times { |i| pad[i] = padded_key[i] ^ 0x5c_u8 }
          @outer = SHA256::Context.new
          @outer.update(pad.to_slice)
          @outer_prefix = @outer.state
        ensure
          Secure.zeroize(padded_key.to_slice, pad.to_slice)
        end

        reset
      end

      # Overwrite everything derived from the key: both saved chaining values
      # and both running SHA-256 states. The context cannot be used afterwards
      # (a later `#reset` restores an all-zero prefix, so any MAC computed from
      # it is wrong, and it never reveals the key). Idempotent and allocation
      # free; call it in an `ensure` once a method-local context is done.
      def wipe : Nil
        @inner.wipe
        @outer.wipe
        Secure.zeroize(@inner_prefix.to_slice)
        Secure.zeroize(@outer_prefix.to_slice)
      end

      # Start a new MAC under the same key.
      def reset : Nil
        @inner.load_state(@inner_prefix, BLOCK_SIZE.to_u64)
        @outer.load_state(@outer_prefix, BLOCK_SIZE.to_u64)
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
        inner_digest = uninitialized StaticArray(UInt8, DIGEST_SIZE)
        inner = inner_digest.to_slice
        begin
          @inner.final(inner)
          @outer.update(inner)
          @outer.final(dst)
        ensure
          Secure.zeroize(inner)
        end
      end
    end

    # Compute HMAC-SHA256 of *data* under *key*. Returns a 32-byte digest.
    def self.digest(key : Bytes, data : Bytes) : Bytes
      context = Context.new(key)
      begin
        context.update(data)
        context.final
      ensure
        context.wipe
      end
    end
  end
end
