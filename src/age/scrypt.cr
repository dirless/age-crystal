# Pure Crystal scrypt (RFC 7914) on top of Age::SHA256 and Age::HMAC.
#
# `hash` runs the three stages of RFC 7914 section 6: PBKDF2-HMAC-SHA256 to
# expand password || salt into p blocks, ROMix over each block, then
# PBKDF2-HMAC-SHA256 again to the requested key length. Every scratch buffer is
# allocated once per call and reused by all iterations; the only allocation that
# scales with the work factor is the V array inside ROMix, which is exactly what
# makes scrypt memory hard.

require "./secure"
require "./sha256"
require "./hmac"

module Age
  module Scrypt
    # Work factor the age passphrase stanza uses by default (N = 2^18, r = 8,
    # p = 1, which is the age CLI tuning of about 256 MiB and one second).
    DEFAULT_LOG_N = 18

    # Largest log_n `derive_passphrase_key` accepts (N = 2^30 still fits Int32).
    MAX_LOG_N = 30

    # The age spec salts the passphrase KDF with 16 random bytes.
    SALT_SIZE = 16

    # Prefix age folds into the salt, so a passphrase-derived key can never be
    # confused with a key derived by another protocol.
    SCRYPT_INFO = "age-encryption.org/v1/scrypt"

    # BlockMix operates on 64-byte blocks, and 2r of them form one ROMix input.
    BLOCK_SIZE = 64

    # Largest single V chunk, in bytes. A Crystal slice is sized by an Int32, so
    # the full N * 128 * r buffer (4 GiB at N = 2^22, r = 8) cannot be one Bytes.
    # V is held as equal chunks of a power-of-two number of blocks instead.
    MAX_CHUNK_BYTES = 1_i64 << 30

    # scrypt(password, salt, N, r, p, dkLen), RFC 7914 section 6. Parameters out
    # of range raise `Age::Error`, so a hostile stanza can never leak another
    # exception type out of `Age.decrypt`.
    def self.hash(password : Bytes, salt : Bytes, n : Int32, r : Int32, p : Int32, dk_len : Int32) : Bytes
      raise Error.new("scrypt N must be a power of two greater than 1") unless n > 1 && (n & (n - 1)) == 0
      raise Error.new("scrypt r must be at least 1") if r < 1
      raise Error.new("scrypt p must be at least 1") if p < 1
      raise Error.new("scrypt dk_len must not be negative") if dk_len < 0
      # One block is 128 * r bytes and must fit a chunk; p blocks form the
      # PBKDF2 output, which is a single slice.
      raise Error.new("scrypt r is too large") if r.to_i64 * 128 > MAX_CHUNK_BYTES
      block_len = 128 * r
      raise Error.new("scrypt p * 128 * r is too large") if p.to_i64 * block_len > Int32::MAX

      # Step 1: B = PBKDF2(P, S, 1, p * 128 * r), then ROMix every block in place.
      blocks = pbkdf2_sha256(password, salt, p * block_len)
      begin
        i = 0
        while i < p
          romix(blocks[i * block_len, block_len], n, r)
          i += 1
        end

        # Step 3: DK = PBKDF2(P, B, 1, dkLen).
        pbkdf2_sha256(password, blocks, dk_len)
      ensure
        # B is derived from the passphrase and the scrambled output.
        Secure.zeroize(blocks)
      end
    end

    # The age passphrase key: 32 bytes of scrypt over the passphrase, salted
    # with the info string followed by the stanza's salt (age spec, scrypt
    # recipient). Pass the stanza's logN here when converting an existing file;
    # the default is what a new passphrase file should be written with.
    def self.derive_passphrase_key(passphrase : Bytes, salt : Bytes, log_n : Int32 = DEFAULT_LOG_N) : Bytes
      # A work factor the shift cannot represent would be rejected by `hash`
      # anyway, but with a misleading power-of-two message.
      raise Error.new("scrypt log_n must be between 1 and #{MAX_LOG_N}") unless 1 <= log_n <= MAX_LOG_N

      # age passes the info string as a prefix of the salt, so join the two once
      # into the buffer scrypt sees.
      info = SCRYPT_INFO.to_slice
      full_salt = Bytes.new(info.size + salt.size)
      info.copy_to(full_salt)
      salt.copy_to(full_salt + info.size)

      begin
        hash(passphrase, full_salt, 1 << log_n, 8, 1, 32)
      ensure
        Secure.zeroize(full_salt)
      end
    end

    # PBKDF2-HMAC-SHA256 (RFC 8018 section 5.2) with c = 1, the only iteration
    # count scrypt uses: T(i) = HMAC(password, salt || INT_32_BE(i)).
    private def self.pbkdf2_sha256(password : Bytes, salt : Bytes, dk_len : Int32) : Bytes
      output = Bytes.new(dk_len)
      return output if dk_len == 0

      # salt || INT(i) lives in one buffer whose last four bytes are rewritten
      # per block, and the digest is a stack StaticArray, so the only heap
      # allocation here is the output.
      salt_counter = Bytes.new(salt.size + 4)
      salt.copy_to(salt_counter)

      block_digest = StaticArray(UInt8, HMAC::DIGEST_SIZE).new(0_u8)
      block = block_digest.to_slice

      # One context for every block: the key is folded into the pads once and
      # each block only resets back to that state.
      hmac = HMAC::Context.new(password)

      begin
        written = 0
        counter = 0_u32
        while written < dk_len
          counter &+= 1
          salt_counter[salt.size] = (counter >> 24).to_u8!
          salt_counter[salt.size + 1] = (counter >> 16).to_u8!
          salt_counter[salt.size + 2] = (counter >> 8).to_u8!
          salt_counter[salt.size + 3] = counter.to_u8!

          hmac.reset
          hmac.update(salt_counter)
          hmac.final(block)

          take = Math.min(HMAC::DIGEST_SIZE, dk_len - written)
          block[0, take].copy_to(output + written)
          written += take
        end
      ensure
        # salt_counter holds a full copy of the salt. The second call's salt is
        # B, the ROMix output, and with B || INT(1) in hand an attacker tests
        # passphrase guesses with one HMAC each, skipping ROMix entirely.
        hmac.wipe
        Secure.zeroize(block)
        Secure.zeroize(salt_counter)
      end

      output
    end

    # RFC 7914 section 5 ROMix: fill V with N successive BlockMix outputs, then
    # walk N data-dependent indices, folding a stored block back in each time.
    #
    # V is N blocks of 128 * r bytes, which exceeds an Int32 slice at N = 2^21
    # with r = 8. It is stored as chunks of `per_chunk` blocks (a power of two,
    # so block j lives in chunk `j >> shift` at block `j & mask`), and every
    # offset is computed in 64 bits.
    private def self.romix(block : Bytes, n : Int32, r : Int32) : Nil
      block_len = 128 * r
      shift = 0
      while (1_i64 << (shift + 1)) * block_len <= MAX_CHUNK_BYTES && (1_i64 << (shift + 1)) <= n
        shift += 1
      end
      per_chunk = 1_i64 << shift
      mask = (per_chunk - 1).to_u64
      chunk_count = (n.to_i64 // per_chunk).to_i32

      chunks = Array(Bytes).new(chunk_count)
      x = Bytes.new(block_len)
      y = Bytes.new(block_len)
      begin
        chunk_count.times { chunks << Bytes.new((per_chunk * block_len).to_i32) }
        block.copy_to(x)

        i = 0_u64
        while i < n
          dst = chunks[(i >> shift).to_i32].to_unsafe + (i & mask).to_i64 * block_len
          x.to_unsafe.copy_to(dst, block_len)
          block_mix(x, y, r)
          # BlockMix reads x and writes y, so the two swap roles instead of the
          # result being copied back.
          x, y = y, x
          i += 1
        end

        # Every buffer here comes from Bytes.new and every offset is a multiple
        # of 128 * r, so all of them stay 8-byte aligned and a whole-word xor is
        # safe. Xoring whole words instead of bytes says the same thing about the
        # bytes and is several times fewer operations.
        word_count = block_len // 8

        i = 0_u64
        while i < n
          # Integerify(X) is the first word of the last 64-byte block, read
          # little endian. N is a power of two, so the modulus is a mask.
          j = integerify(x, r) & (n - 1).to_u64
          # X alternates between the two buffers, so its base pointer is taken
          # per iteration.
          x_words = x.to_unsafe.as(Pointer(UInt64))
          v_words = (chunks[(j >> shift).to_i32].to_unsafe + (j & mask).to_i64 * block_len).as(Pointer(UInt64))
          k = 0
          while k < word_count
            x_words[k] = x_words[k] ^ v_words[k]
            k += 1
          end
          block_mix(x, y, r)
          x, y = y, x
          i += 1
        end

        x.copy_to(block)
      ensure
        chunks.each { |chunk| Secure.zeroize(chunk) }
        Secure.zeroize(x)
        Secure.zeroize(y)
      end
    end

    # RFC 7914 section 4 BlockMix: X takes B[2r-1] xor B[i] through the
    # Salsa20/8 core for i in 0...2r, and the results are emitted as the even
    # numbered ones followed by the odd numbered ones. Writing each result
    # straight to its final slot means no shuffle pass afterwards.
    private def self.block_mix(x : Bytes, y : Bytes, r : Int32) : Nil
      x_ptr = x.to_unsafe
      y_ptr = y.to_unsafe
      t = block_words(x_ptr + (2 * r - 1) * BLOCK_SIZE)
      mixed = uninitialized StaticArray(UInt32, 16)
      result = uninitialized StaticArray(UInt32, 16)

      i = 0
      while i < 2 * r
        block = block_words(x_ptr + i * BLOCK_SIZE)
        t_ptr = t.to_unsafe
        mixed_ptr = mixed.to_unsafe
        16.times { |k| mixed_ptr[k] = t_ptr[k] ^ block[k] }
        salsa20_8(mixed_ptr, result.to_unsafe)
        slot = i // 2 + (i.odd? ? r : 0)
        store_block_words(result, y_ptr + slot * BLOCK_SIZE)
        # The Salsa20/8 output is the running X of the next iteration.
        t = result
        i += 1
      end
    end

    # Salsa20/8 core (RFC 7914 section 3): four double rounds over the 16 input
    # words, added back to the input. Everything stays in UInt32 with wrapping
    # adds because the core is defined modulo 2^32. Words go in and out through
    # pointers so no 64-byte struct is copied per call.
    private def self.salsa20_8(input : Pointer(UInt32), output : Pointer(UInt32)) : Nil
      x0 = input[0]
      x1 = input[1]
      x2 = input[2]
      x3 = input[3]
      x4 = input[4]
      x5 = input[5]
      x6 = input[6]
      x7 = input[7]
      x8 = input[8]
      x9 = input[9]
      x10 = input[10]
      x11 = input[11]
      x12 = input[12]
      x13 = input[13]
      x14 = input[14]
      x15 = input[15]

      round = 0
      while round < 4
        # Column round.
        x4 ^= (x0 &+ x12).rotate_left(7)
        x8 ^= (x4 &+ x0).rotate_left(9)
        x12 ^= (x8 &+ x4).rotate_left(13)
        x0 ^= (x12 &+ x8).rotate_left(18)
        x9 ^= (x5 &+ x1).rotate_left(7)
        x13 ^= (x9 &+ x5).rotate_left(9)
        x1 ^= (x13 &+ x9).rotate_left(13)
        x5 ^= (x1 &+ x13).rotate_left(18)
        x14 ^= (x10 &+ x6).rotate_left(7)
        x2 ^= (x14 &+ x10).rotate_left(9)
        x6 ^= (x2 &+ x14).rotate_left(13)
        x10 ^= (x6 &+ x2).rotate_left(18)
        x3 ^= (x15 &+ x11).rotate_left(7)
        x7 ^= (x3 &+ x15).rotate_left(9)
        x11 ^= (x7 &+ x3).rotate_left(13)
        x15 ^= (x11 &+ x7).rotate_left(18)

        # Row round.
        x1 ^= (x0 &+ x3).rotate_left(7)
        x2 ^= (x1 &+ x0).rotate_left(9)
        x3 ^= (x2 &+ x1).rotate_left(13)
        x0 ^= (x3 &+ x2).rotate_left(18)
        x6 ^= (x5 &+ x4).rotate_left(7)
        x7 ^= (x6 &+ x5).rotate_left(9)
        x4 ^= (x7 &+ x6).rotate_left(13)
        x5 ^= (x4 &+ x7).rotate_left(18)
        x11 ^= (x10 &+ x9).rotate_left(7)
        x8 ^= (x11 &+ x10).rotate_left(9)
        x9 ^= (x8 &+ x11).rotate_left(13)
        x10 ^= (x9 &+ x8).rotate_left(18)
        x12 ^= (x15 &+ x14).rotate_left(7)
        x13 ^= (x12 &+ x15).rotate_left(9)
        x14 ^= (x13 &+ x12).rotate_left(13)
        x15 ^= (x14 &+ x13).rotate_left(18)

        round += 1
      end

      output[0] = x0 &+ input[0]
      output[1] = x1 &+ input[1]
      output[2] = x2 &+ input[2]
      output[3] = x3 &+ input[3]
      output[4] = x4 &+ input[4]
      output[5] = x5 &+ input[5]
      output[6] = x6 &+ input[6]
      output[7] = x7 &+ input[7]
      output[8] = x8 &+ input[8]
      output[9] = x9 &+ input[9]
      output[10] = x10 &+ input[10]
      output[11] = x11 &+ input[11]
      output[12] = x12 &+ input[12]
      output[13] = x13 &+ input[13]
      output[14] = x14 &+ input[14]
      output[15] = x15 &+ input[15]
    end

    # Read one 64-byte block as 16 little-endian words. On a little-endian host
    # the words are the block itself, so the whole block moves with one copy
    # instead of four byte loads and three shifts per word.
    private def self.block_words(p : Pointer(UInt8)) : StaticArray(UInt32, 16)
      words = uninitialized StaticArray(UInt32, 16)
      {% if flag?(:big_endian) %}
        16.times do |k|
          words.to_unsafe[k] = IO::ByteFormat::LittleEndian.decode(UInt32, Slice.new(p + k * 4, 4))
        end
      {% else %}
        Slice.new(p, BLOCK_SIZE).copy_to(words.to_unsafe.as(Pointer(UInt8)), BLOCK_SIZE)
      {% end %}
      words
    end

    private def self.store_block_words(words : StaticArray(UInt32, 16), p : Pointer(UInt8)) : Nil
      {% if flag?(:big_endian) %}
        16.times do |k|
          IO::ByteFormat::LittleEndian.encode(words[k], Slice.new(p + k * 4, 4))
        end
      {% else %}
        words.to_slice.copy_to(p.as(Pointer(UInt32)), 16)
      {% end %}
    end

    # Integerify(X): the little-endian first word of the last 64-byte block.
    private def self.integerify(x : Bytes, r : Int32) : UInt64
      IO::ByteFormat::LittleEndian.decode(UInt64, x[(2 * r - 1) * BLOCK_SIZE, 8])
    end
  end
end
