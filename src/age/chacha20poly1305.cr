# Pure Crystal ChaCha20-Poly1305 AEAD per RFC 8439.
# IETF variant (96-bit nonce, 32-bit counter).
#
# ChaCha20: RFC 8439 §2.3 (little-endian state words).
# Poly1305: RFC 8439 §2.5 (5-limb 26-bit accumulator, per-block "1" bit).
# AEAD:     RFC 8439 §2.8 (empty AAD; framing = ciphertext || LE64(0) || LE64(ct_len)).
#
# The hot paths allocate nothing: a keystream block is written into a stack buffer,
# the block XOR walks raw pointers, and Poly1305 runs as a streaming accumulator fed
# straight from the ciphertext slice, so the padded full-length MAC input copy is
# never materialised.

require "./constant_time"
require "./secure"

module Age
  # Poly1305 one-time MAC (RFC 8439 §2.5).
  #
  # `State` is a streaming accumulator; `mac` is a one-shot wrapper around it.
  module Poly1305
    KEY_SIZE   =            32
    TAG_SIZE   =            16
    BLOCK_SIZE =            16
    LIMB_MASK  = 0x3ffffff_u64

    # One-shot MAC of msg under a 32-byte one-time key (r || s). Returns a fresh tag.
    def self.mac(key : Bytes, msg : Bytes) : Bytes
      tag = Bytes.new(TAG_SIZE)
      state = State.new(key)
      begin
        state.update(msg)
        state.final(tag)
      ensure
        state.wipe
      end
      tag
    end

    # Streaming Poly1305: absorb message bytes with `update`, read the tag with
    # `final`. Any number of `update` calls is allowed; full blocks are absorbed
    # where they lie in the caller's slice and a trailing partial block is buffered
    # until more data arrives.
    #
    # This is a struct on purpose: it lives on the caller's stack, so the AEAD hot
    # path (one State per 64 KiB chunk) allocates nothing. The price is value
    # semantics. Assigning a State, storing it in another object, or passing it to
    # a method that does not take it by reference copies the accumulator, and the
    # copy then diverges silently (a wrong tag, no error). Keep it in one local
    # variable and call `update`, `final` and `wipe` on that variable only.
    struct State
      @r : StaticArray(UInt64, 5)
      @s : StaticArray(UInt32, 4)
      @h : StaticArray(UInt64, 5)
      @buffered : StaticArray(UInt8, BLOCK_SIZE)
      @buffered_bytes : Int32

      def initialize(key : Bytes)
        raise Age::Error.new("Poly1305 key must be #{KEY_SIZE} bytes") if key.size != KEY_SIZE

        # Clamp r per RFC 8439 §2.5 (bytes 3, 7, 11, 15 &= 0x0f and bytes 4, 8, 12 &= 0xfc)
        # by masking whole little-endian words, so the key is never copied.
        w0 = u32_le(key.to_unsafe, 0) & 0x0fffffff_u32
        w1 = u32_le(key.to_unsafe, 4) & 0x0ffffffc_u32
        w2 = u32_le(key.to_unsafe, 8) & 0x0ffffffc_u32
        w3 = u32_le(key.to_unsafe, 12) & 0x0ffffffc_u32

        # Split r into 5 overlapping 26-bit limbs (RFC 8439 §2.5.1). Limb i starts at
        # key byte 3i, so the reads straddle the clamped words above.
        @r = uninitialized UInt64[5]
        @r[0] = w0.to_u64 & LIMB_MASK
        @r[1] = ((w0 >> 24) | (w1 << 8)).to_u64 >> 2 & LIMB_MASK
        @r[2] = ((w1 >> 16) | (w2 << 16)).to_u64 >> 4 & LIMB_MASK
        @r[3] = ((w2 >> 8) | (w3 << 24)).to_u64 >> 6 & LIMB_MASK
        @r[4] = (w3.to_u64 >> 8) & LIMB_MASK

        @s = uninitialized UInt32[4]
        @s[0] = u32_le(key.to_unsafe, 16)
        @s[1] = u32_le(key.to_unsafe, 20)
        @s[2] = u32_le(key.to_unsafe, 24)
        @s[3] = u32_le(key.to_unsafe, 28)

        @h = StaticArray(UInt64, 5).new(0_u64)
        @buffered = StaticArray(UInt8, BLOCK_SIZE).new(0_u8)
        @buffered_bytes = 0
      end

      # Absorbs msg into the accumulator.
      def update(msg : Bytes) : Nil
        len = msg.size
        off = 0
        ptr = msg.to_unsafe

        if @buffered_bytes > 0
          fill = @buffered_bytes
          take = {BLOCK_SIZE - fill, len}.min
          (@buffered.to_unsafe + fill).copy_from(ptr, take)
          @buffered_bytes = fill + take
          off = take
          return if @buffered_bytes < BLOCK_SIZE
          absorb_full_block(@buffered.to_unsafe)
          @buffered_bytes = 0
        end

        while len - off >= BLOCK_SIZE
          absorb_full_block(ptr + off)
          off += BLOCK_SIZE
        end

        rest = len - off
        if rest > 0
          @buffered.to_unsafe.copy_from(ptr + off, rest)
          @buffered_bytes = rest
        end
      end

      # Overwrites the one-time key halves (r, s), the accumulator and the buffered
      # partial block with zeros. Call it in an `ensure` on the variable that holds
      # the State, never on a copy: a copy's wipe leaves the original intact. The
      # State is not usable afterwards (`final` yields an all-zero tag). Idempotent
      # and allocation free.
      def wipe : Nil
        Secure.zeroize(@r.to_slice)
        Secure.zeroize(@s.to_slice)
        Secure.zeroize(@h.to_slice)
        Secure.zeroize(@buffered.to_slice)
        @buffered_bytes = 0
      end

      # Writes the 16-byte tag into dst, absorbing any buffered tail first.
      def final(dst : Bytes) : Nil
        raise Age::Error.new("Poly1305 output buffer too small") if dst.size < TAG_SIZE

        if @buffered_bytes > 0
          blk = StaticArray(UInt8, BLOCK_SIZE).new(0_u8)
          blk.to_unsafe.copy_from(@buffered.to_unsafe, @buffered_bytes)
          # The "1" bit sits right after the remaining bytes, which for a zero-padded
          # block is the same 130-bit value as the RFC's 17-byte block.
          blk.to_unsafe[@buffered_bytes] = 0x01_u8
          absorb_tail_block(blk.to_unsafe)
          Secure.zeroize(blk.to_slice)
          @buffered_bytes = 0
        end

        h0 = @h[0]
        h1 = @h[1]
        h2 = @h[2]
        h3 = @h[3]
        h4 = @h[4]

        # RFC 8439 section 2.5.1: the accumulator is only reduced modulo 2^130 so
        # far, so finish by subtracting p = 2^130 - 5 when it is at least p. Adding
        # 5 and watching for a borrow out of the top limb picks between h and h - p
        # without a branch, which keeps the comparison constant time.
        g0 = h0 &+ 5
        carry = g0 >> 26
        g0 &= LIMB_MASK
        g1 = h1 &+ carry
        carry = g1 >> 26
        g1 &= LIMB_MASK
        g2 = h2 &+ carry
        carry = g2 >> 26
        g2 &= LIMB_MASK
        g3 = h3 &+ carry
        carry = g3 >> 26
        g3 &= LIMB_MASK
        g4 = h4 &+ carry &- (1_u64 << 26)

        mask = (g4 >> 63) &- 1
        g4 &= LIMB_MASK
        h0 = (h0 & ~mask) | (g0 & mask)
        h1 = (h1 & ~mask) | (g1 & mask)
        h2 = (h2 & ~mask) | (g2 & mask)
        h3 = (h3 & ~mask) | (g3 & mask)
        h4 = (h4 & ~mask) | (g4 & mask)

        # Fold the 5x26-bit limbs into 4x32-bit words holding bits 0..127.
        v0 = (h0 | h1 << 26) & 0xFFFFFFFF_u64
        v1 = (h1 >> 6 | h2 << 20) & 0xFFFFFFFF_u64
        v2 = (h2 >> 12 | h3 << 14) & 0xFFFFFFFF_u64
        v3 = (h3 >> 18 | h4 << 8) & 0xFFFFFFFF_u64

        # tag = (h + s) mod 2^128, with the carries rippling up.
        c0 = v0 &+ @s[0].to_u64
        c1 = v1 &+ @s[1].to_u64 &+ (c0 >> 32)
        c2 = v2 &+ @s[2].to_u64 &+ (c1 >> 32)
        c3 = v3 &+ @s[3].to_u64 &+ (c2 >> 32)

        d = dst.to_unsafe
        put_u32_le(d, 0, c0.to_u32!)
        put_u32_le(d, 4, c1.to_u32!)
        put_u32_le(d, 8, c2.to_u32!)
        put_u32_le(d, 12, c3.to_u32!)
      end

      # Absorbs one full 16-byte block. No copy and no buffer: the block is read where
      # it lies, and the RFC's trailing 0x01 bit is set straight into limb 4.
      @[AlwaysInline]
      private def absorb_full_block(m : Pointer(UInt8)) : Nil
        absorb_words(
          (u32_le(m, 0).to_u64) & LIMB_MASK,
          (u32_le(m, 3).to_u64 >> 2) & LIMB_MASK,
          (u32_le(m, 6).to_u64 >> 4) & LIMB_MASK,
          (u32_le(m, 9).to_u64 >> 6) & LIMB_MASK,
          ((u32_le(m, 12).to_u64 >> 8) | (1_u64 << 24)) & LIMB_MASK)
      end

      # Absorbs the zero-padded final block, whose 0x01 bit is already at byte n.
      @[AlwaysInline]
      private def absorb_tail_block(m : Pointer(UInt8)) : Nil
        absorb_words(
          (u32_le(m, 0).to_u64) & LIMB_MASK,
          (u32_le(m, 3).to_u64 >> 2) & LIMB_MASK,
          (u32_le(m, 6).to_u64 >> 4) & LIMB_MASK,
          (u32_le(m, 9).to_u64 >> 6) & LIMB_MASK,
          (u32_le(m, 12).to_u64 >> 8) & LIMB_MASK)
      end

      # h = (h + m) * r mod (2^130 - 5), keeping 5x26-bit limbs throughout.
      @[AlwaysInline]
      private def absorb_words(m0 : UInt64, m1 : UInt64, m2 : UInt64, m3 : UInt64, m4 : UInt64) : Nil
        h0 = @h[0] &+ m0
        h1 = @h[1] &+ m1
        h2 = @h[2] &+ m2
        h3 = @h[3] &+ m3
        h4 = @h[4] &+ m4
        r0 = @r[0]
        r1 = @r[1]
        r2 = @r[2]
        r3 = @r[3]
        r4 = @r[4]

        # Schoolbook 5x5 into nine partial sums (each < 2^56).
        u0 = h0 &* r0
        u1 = h0 &* r1 &+ h1 &* r0
        u2 = h0 &* r2 &+ h1 &* r1 &+ h2 &* r0
        u3 = h0 &* r3 &+ h1 &* r2 &+ h2 &* r1 &+ h3 &* r0
        u4 = h0 &* r4 &+ h1 &* r3 &+ h2 &* r2 &+ h3 &* r1 &+ h4 &* r0
        u5 = h1 &* r4 &+ h2 &* r3 &+ h3 &* r2 &+ h4 &* r1
        u6 = h2 &* r4 &+ h3 &* r3 &+ h4 &* r2
        u7 = h3 &* r4 &+ h4 &* r3
        u8 = h4 &* r4

        # 2^130 ≡ 5 (mod 2^130 - 5): fold limbs 5..8 back down.
        u0 &+= u5 &* 5
        u1 &+= u6 &* 5
        u2 &+= u7 &* 5
        u3 &+= u8 &* 5

        # Normalise to 26-bit limbs, carrying across.
        carry = 0_u64
        t = u0 &+ carry
        h0 = t & LIMB_MASK
        carry = t >> 26
        t = u1 &+ carry
        h1 = t & LIMB_MASK
        carry = t >> 26
        t = u2 &+ carry
        h2 = t & LIMB_MASK
        carry = t >> 26
        t = u3 &+ carry
        h3 = t & LIMB_MASK
        carry = t >> 26
        t = u4 &+ carry
        h4 = t & LIMB_MASK
        carry = t >> 26

        # The final carry is another 2^130, so it folds back into limb 0 as 5.
        h0 &+= carry &* 5
        carry = h0 >> 26
        h0 &= LIMB_MASK
        h1 &+= carry
        carry = h1 >> 26
        h1 &= LIMB_MASK
        h2 &+= carry
        carry = h2 >> 26
        h2 &= LIMB_MASK
        h3 &+= carry
        carry = h3 >> 26
        h3 &= LIMB_MASK
        h4 &+= carry

        @h[0] = h0
        @h[1] = h1
        @h[2] = h2
        @h[3] = h3
        @h[4] = h4
      end

      # Little-endian 32-bit load. Reads byte by byte, so it is unaligned-safe.
      @[AlwaysInline]
      private def u32_le(ptr : Pointer(UInt8), off : Int) : UInt32
        ptr[off].to_u32 | ptr[off + 1].to_u32 << 8 |
          ptr[off + 2].to_u32 << 16 | ptr[off + 3].to_u32 << 24
      end

      @[AlwaysInline]
      private def put_u32_le(ptr : Pointer(UInt8), off : Int, v : UInt32) : Nil
        ptr[off] = v.to_u8!
        ptr[off + 1] = (v >> 8).to_u8!
        ptr[off + 2] = (v >> 16).to_u8!
        ptr[off + 3] = (v >> 24).to_u8!
      end
    end
  end

  module ChaCha20Poly1305
    TAG_SIZE   = 16
    KEY_SIZE   = 32
    NONCE_SIZE = 12
    BLOCK_SIZE = 64

    # Encrypt plaintext. Returns ciphertext || 16-byte Poly1305 tag.
    def self.encrypt(key : Bytes, nonce : Bytes, plaintext : Bytes) : Bytes
      raise Age::Error.new("Plaintext too large for ChaCha20-Poly1305") if plaintext.size > Int32::MAX - TAG_SIZE
      sealed = Bytes.new(plaintext.size + TAG_SIZE)
      encrypt(key, nonce, plaintext, sealed)
      sealed
    end

    # Encrypt into dst, which receives plaintext.size + TAG_SIZE bytes at offset 0.
    # Allocates nothing. dst must not overlap plaintext.
    def self.encrypt(key : Bytes, nonce : Bytes, plaintext : Bytes, dst : Bytes) : Nil
      check_params(key, nonce)
      ct_len = plaintext.size
      raise Age::Error.new("Output buffer too small for ChaCha20-Poly1305 ciphertext") if dst.size.to_i64 < ct_len.to_i64 + TAG_SIZE

      state = state_words(key, nonce)

      # Counter 0 seeds the Poly1305 one-time key; payload bytes start at counter 1.
      block0 = uninitialized UInt8[BLOCK_SIZE]
      begin
        chacha20_block(state, 0_u32, block0.to_unsafe)

        chacha20_xor(state, 1_u32, plaintext, 0, dst, 0, ct_len)
        aead_tag(block0.to_unsafe, dst, ct_len, dst.to_unsafe + ct_len)
      ensure
        # block0 holds the Poly1305 one-time key and state the cipher key.
        Secure.zeroize(block0.to_slice)
        Secure.zeroize(state.to_slice)
      end
    end

    # Decrypt ciphertext || 16-byte tag. Returns plaintext or raises Age::Error.
    def self.decrypt(key : Bytes, nonce : Bytes, ciphertext : Bytes) : Bytes
      raise Age::Error.new("Ciphertext too short for ChaCha20-Poly1305") if ciphertext.size < TAG_SIZE
      plaintext = Bytes.new(ciphertext.size - TAG_SIZE)
      decrypt(key, nonce, ciphertext, plaintext)
      plaintext
    end

    # Decrypt sealed (ciphertext || tag) into dst, which receives sealed.size - TAG_SIZE
    # bytes at offset 0. Allocates nothing. dst must not overlap sealed.
    #
    # The tag is verified over the ciphertext before any plaintext is written, so dst
    # still holds whatever it held before when the tag does not match.
    def self.decrypt(key : Bytes, nonce : Bytes, sealed : Bytes, dst : Bytes) : Nil
      raise Age::Error.new("Ciphertext too short for ChaCha20-Poly1305") if sealed.size < TAG_SIZE
      check_params(key, nonce)
      ct_len = sealed.size - TAG_SIZE
      raise Age::Error.new("Output buffer too small for ChaCha20-Poly1305 plaintext") if dst.size < ct_len

      state = state_words(key, nonce)

      block0 = uninitialized UInt8[BLOCK_SIZE]
      expected = uninitialized UInt8[TAG_SIZE]
      begin
        chacha20_block(state, 0_u32, block0.to_unsafe)

        aead_tag(block0.to_unsafe, sealed, ct_len, expected.to_unsafe)
        tag = Slice.new(sealed.to_unsafe + ct_len, TAG_SIZE)
        unless Age::ConstantTime.eq(Slice.new(expected.to_unsafe, TAG_SIZE), tag)
          raise Age::Error.new("Decryption failed: authentication tag mismatch")
        end

        chacha20_xor(state, 1_u32, sealed, 0, dst, 0, ct_len)
      ensure
        # On a mismatch, expected is a valid tag for the forged ciphertext.
        Secure.zeroize(expected.to_slice)
        Secure.zeroize(block0.to_slice)
        Secure.zeroize(state.to_slice)
      end
    end

    # ==================== AEAD framing ====================

    # RFC 8439 §2.8 tag for empty AAD: the MAC input is
    # ciphertext || pad16(ciphertext) || LE64(0) || LE64(ct_len).
    # The ciphertext is streamed through the accumulator in place; only the pad and
    # the two length words go through a 32-byte stack buffer at the end.
    private def self.aead_tag(mac_key : Pointer(UInt8), ciphertext : Bytes, ct_len : Int, tag : Pointer(UInt8)) : Nil
      mac = Poly1305::State.new(Slice.new(mac_key, Poly1305::KEY_SIZE))
      begin
        mac.update(Slice.new(ciphertext.to_unsafe, ct_len))

        tail = uninitialized UInt8[32]
        pad = (Poly1305::BLOCK_SIZE - ct_len % Poly1305::BLOCK_SIZE) % Poly1305::BLOCK_SIZE
        tp = tail.to_unsafe
        tp.clear(pad + 8) # pad16(ciphertext), then the eight zero bytes of LE64(0)
        len64 = ct_len.to_u64
        8.times { |i| tp[pad + 8 + i] = (len64 >> (i * 8)).to_u8! }
        mac.update(Slice.new(tp, pad + 16))
        mac.final(Slice.new(tag, Poly1305::TAG_SIZE))
      ensure
        mac.wipe
      end
    end

    # ==================== ChaCha20 ====================

    private macro qr(a, b, c, d)
      {{ a }} &+= {{ b }}; {{ d }} ^= {{ a }}; {{ d }} = {{ d }}.rotate_left(16)
      {{ c }} &+= {{ d }}; {{ b }} ^= {{ c }}; {{ b }} = {{ b }}.rotate_left(12)
      {{ a }} &+= {{ b }}; {{ d }} ^= {{ a }}; {{ d }} = {{ d }}.rotate_left(8)
      {{ c }} &+= {{ d }}; {{ b }} ^= {{ c }}; {{ b }} = {{ b }}.rotate_left(7)
    end

    # Key words followed by nonce words: the constant part of the RFC 8439 state.
    # Computed once per encrypt/decrypt call, so a block only bumps the counter.
    private def self.state_words(key : Bytes, nonce : Bytes) : StaticArray(UInt32, 11)
      kw = uninitialized UInt32[11]
      kw[0] = u32_le(key.to_unsafe, 0)
      kw[1] = u32_le(key.to_unsafe, 4)
      kw[2] = u32_le(key.to_unsafe, 8)
      kw[3] = u32_le(key.to_unsafe, 12)
      kw[4] = u32_le(key.to_unsafe, 16)
      kw[5] = u32_le(key.to_unsafe, 20)
      kw[6] = u32_le(key.to_unsafe, 24)
      kw[7] = u32_le(key.to_unsafe, 28)
      kw[8] = u32_le(nonce.to_unsafe, 0)
      kw[9] = u32_le(nonce.to_unsafe, 4)
      kw[10] = u32_le(nonce.to_unsafe, 8)
      kw
    end

    # Writes one 64-byte keystream block into ks. Every state word lives in a local,
    # so the quarter rounds are register arithmetic with no array indexing at all.
    private def self.chacha20_block(kw : StaticArray(UInt32, 11), counter : UInt32, ks : Pointer(UInt8)) : Nil
      x0 = 0x61707865_u32
      x1 = 0x3320646e_u32
      x2 = 0x79622d32_u32
      x3 = 0x6b206574_u32
      x4 = kw[0]
      x5 = kw[1]
      x6 = kw[2]
      x7 = kw[3]
      x8 = kw[4]
      x9 = kw[5]
      x10 = kw[6]
      x11 = kw[7]
      x12 = counter
      x13 = kw[8]
      x14 = kw[9]
      x15 = kw[10]

      10.times do
        qr(x0, x4, x8, x12)
        qr(x1, x5, x9, x13)
        qr(x2, x6, x10, x14)
        qr(x3, x7, x11, x15)
        qr(x0, x5, x10, x15)
        qr(x1, x6, x11, x12)
        qr(x2, x7, x8, x13)
        qr(x3, x4, x9, x14)
      end

      x0 &+= 0x61707865_u32
      x1 &+= 0x3320646e_u32
      x2 &+= 0x79622d32_u32
      x3 &+= 0x6b206574_u32
      x4 &+= kw[0]
      x5 &+= kw[1]
      x6 &+= kw[2]
      x7 &+= kw[3]
      x8 &+= kw[4]
      x9 &+= kw[5]
      x10 &+= kw[6]
      x11 &+= kw[7]
      x12 &+= counter
      x13 &+= kw[8]
      x14 &+= kw[9]
      x15 &+= kw[10]

      put_u32_le(ks, 0, x0)
      put_u32_le(ks, 4, x1)
      put_u32_le(ks, 8, x2)
      put_u32_le(ks, 12, x3)
      put_u32_le(ks, 16, x4)
      put_u32_le(ks, 20, x5)
      put_u32_le(ks, 24, x6)
      put_u32_le(ks, 28, x7)
      put_u32_le(ks, 32, x8)
      put_u32_le(ks, 36, x9)
      put_u32_le(ks, 40, x10)
      put_u32_le(ks, 44, x11)
      put_u32_le(ks, 48, x12)
      put_u32_le(ks, 52, x13)
      put_u32_le(ks, 56, x14)
      put_u32_le(ks, 60, x15)
    end

    # XORs input[in_off, len] with the keystream starting at block `counter` and stores
    # the result at dst[dst_off]. Full blocks run through raw pointers with no bounds
    # checks; the leftover bytes take the same path with a length cap.
    private def self.chacha20_xor(kw : StaticArray(UInt32, 11), counter : UInt32,
                                  input : Bytes, in_off : Int, dst : Bytes, dst_off : Int, len : Int) : Nil
      ks = uninitialized UInt8[BLOCK_SIZE]
      ks_ptr = ks.to_unsafe
      src = input.to_unsafe + in_off
      out = dst.to_unsafe + dst_off
      ctr = counter
      off = 0

      while len - off >= BLOCK_SIZE
        chacha20_block(kw, ctr, ks_ptr)
        k = 0
        while k < BLOCK_SIZE
          out[off + k] = src[off + k] ^ ks_ptr[k]
          k &+= 1
        end
        ctr &+= 1_u32
        off &+= BLOCK_SIZE
      end

      if off < len
        chacha20_block(kw, ctr, ks_ptr)
        k = 0
        while k < len - off
          out[off + k] = src[off + k] ^ ks_ptr[k]
          k &+= 1
        end
      end
      # The last keystream block, which with the ciphertext gives the plaintext.
      Secure.zeroize(ks.to_slice)
    end

    # ==================== Helpers ====================

    private def self.check_params(key : Bytes, nonce : Bytes) : Nil
      raise Age::Error.new("ChaCha20-Poly1305 key must be #{KEY_SIZE} bytes") if key.size != KEY_SIZE
      raise Age::Error.new("ChaCha20-Poly1305 nonce must be #{NONCE_SIZE} bytes") if nonce.size != NONCE_SIZE
    end

    @[AlwaysInline]
    private def self.u32_le(ptr : Pointer(UInt8), off : Int) : UInt32
      ptr[off].to_u32 | ptr[off + 1].to_u32 << 8 |
        ptr[off + 2].to_u32 << 16 | ptr[off + 3].to_u32 << 24
    end

    @[AlwaysInline]
    private def self.put_u32_le(ptr : Pointer(UInt8), off : Int, v : UInt32) : Nil
      ptr[off] = v.to_u8!
      ptr[off + 1] = (v >> 8).to_u8!
      ptr[off + 2] = (v >> 16).to_u8!
      ptr[off + 3] = (v >> 24).to_u8!
    end
  end
end
