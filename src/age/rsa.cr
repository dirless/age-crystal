# Pure Crystal RSAES-OAEP with SHA-256 (RFC 8017).
#
# Both directions are here: an age ssh-rsa recipient wraps the file key with the
# SSH public key, and an ssh-rsa identity unwraps it with the private exponent.
# Arithmetic is 32-bit limbs with 64-bit products and Montgomery
# multiplication, so nothing here divides except by powers of two and no bignum
# library is involved.
#
# The modulus and exponent arrive as SSH mpint byte strings, that is as big
# endian unsigned integers that may carry one redundant leading zero byte. The
# value is what matters, so the padding is dropped and the ciphertext is
# exactly the minimal modulus length, which is the size the age stanza needs.

require "./constant_time"
require "./secure"
require "./sha256"

module Age
  # RSA public-key encryption, OAEP padding, SHA-256 for both the label hash and
  # MGF1.
  module RSA
    # SHA-256 is used for the label hash and for every MGF1 block.
    HASH_LEN = SHA256::DIGEST_SIZE

    # Accepted modulus range. 512 bits is the smallest size any RSA definition
    # allows, the ssh-rsa path insists on 2048, and 8192 bits is where
    # schoolbook arithmetic stops being worth the wait.
    MIN_BITS =  512
    MAX_BITS = 8192

    # RSAES-OAEP encryption, RFC 8017 section 7.1.1, with SHA-256.
    #
    # *modulus* and *exponent* are the SSH mpint values as big-endian bytes,
    # *message* is the (short) plaintext, and *label* is the OAEP label. The
    # result is k = the minimal modulus byte length bytes of ciphertext.
    #
    # *seed* pins the OAEP seed so that the encoding can be checked against a
    # known answer; it defaults to 32 random bytes.
    def self.oaep_encrypt(
      modulus : Bytes,
      exponent : Bytes,
      message : Bytes,
      label : String,
      seed : Bytes? = nil,
    ) : Bytes
      n_bytes = trim(modulus)
      e_bytes = trim(exponent)
      raise Error.new("RSA modulus is zero") if n_bytes.empty?
      raise Error.new("RSA exponent is zero") if e_bytes.empty?
      # An mpint carries at most one redundant leading zero byte, so four or
      # more leave the top 32-bit limb of the value empty and it is not a
      # modulus at all. The check runs on the raw bytes, before the padding is
      # dropped, so the caller cannot slip a shifted modulus through.
      raise Error.new("RSA modulus has a zero top limb") if modulus.size - n_bytes.size >= 4

      bits = bit_length(n_bytes)
      raise Error.new("RSA modulus is too small") if bits < MIN_BITS
      raise Error.new("RSA modulus is too large") if bits > MAX_BITS

      k = n_bytes.size
      # RFC 8017 section 7.1.1 step 1: DB needs the label hash, a 0x01 separator
      # and the seed, so k - 2 * hLen - 2 bytes are all a message can have.
      # A modulus under 2 * hLen + 2 bytes cannot hold even an empty message.
      max_message = k - 2 * HASH_LEN - 2
      raise Error.new("message too long for RSAES-OAEP") if max_message < 0 || message.size > max_message

      seed_bytes = seed || Random::Secure.random_bytes(HASH_LEN)
      raise ArgumentError.new("OAEP seed must be #{HASH_LEN} bytes") unless seed_bytes.size == HASH_LEN

      em = oaep_encode(k, message, label, seed_bytes)

      len = (k + 3) // 4
      n = to_limbs(n_bytes, len)
      # Montgomery arithmetic needs gcd(n, 2^32) = 1 (RFC 8017 section 3.1).
      raise Error.new("RSA modulus must be odd") unless n[0].odd?

      # EM is the message with padding, so it is wiped as soon as it is in limb
      # form and again after the exponentiation.
      base = to_limbs(em, len)
      Secure.zeroize(em)

      result = mod_pow(base, e_bytes, n)
      wipe(base)

      ciphertext = to_bytes(result, k)
      wipe(result)
      ciphertext
    end

    # Bit length of a big-endian unsigned integer, 0 for zero.
    def self.bit_length(value : Bytes) : Int32
      bytes = trim(value)
      return 0 if bytes.empty?
      (bytes.size - 1) * 8 + (8 - bytes[0].leading_zeros_count)
    end

    # RSAES-OAEP decryption, RFC 8017 section 7.1.2, with SHA-256.
    #
    # *modulus* and *private_exponent* are the SSH mpint values as big-endian
    # bytes, *ciphertext* is the k-byte stanza body, and *label* is the OAEP
    # label, which has to be the same string the encryptor used. Returns the
    # message, or raises `Age::Error` when the block does not decode: the OAEP
    # and RSAES checks are the only integrity check an ssh-rsa stanza has.
    def self.oaep_decrypt(
      modulus : Bytes,
      private_exponent : Bytes,
      ciphertext : Bytes,
      label : String,
    ) : Bytes
      n_bytes = trim(modulus)
      d_bytes = trim(private_exponent)
      raise Error.new("RSA modulus is zero") if n_bytes.empty?
      raise Error.new("RSA private exponent is zero") if d_bytes.empty?
      # Same range checks as the encrypting side: a modulus with an empty top
      # limb is not a modulus, and the limb arithmetic needs gcd(n, 2^32) = 1.
      raise Error.new("RSA modulus has a zero top limb") if modulus.size - n_bytes.size >= 4

      bits = bit_length(n_bytes)
      raise Error.new("RSA modulus is too small") if bits < MIN_BITS
      raise Error.new("RSA modulus is too large") if bits > MAX_BITS

      k = n_bytes.size
      raise Error.new("RSA ciphertext length must be #{k} bytes") unless ciphertext.size == k

      len = (k + 3) // 4
      n = to_limbs(n_bytes, len)
      c = to_limbs(ciphertext, len)
      begin
        raise Error.new("RSA modulus must be odd") unless n[0].odd?
        # RSAEP is defined for 0 <= c < n, and a ciphertext at or above the
        # modulus can only come from a corrupted or hostile stanza.
        raise Error.new("RSA ciphertext is out of range") if compare_limbs(c, n) >= 0

        m = mod_pow(c, d_bytes, n)
        begin
          em = to_bytes(m, k)
        ensure
          wipe(m)
        end
      ensure
        wipe(n)
        wipe(c)
      end

      # EM is the OAEP block and holds the message, so it is read and then
      # wiped; `oaep_decode` hands back a copy of just the message bytes.
      begin
        oaep_decode(k, em, label)
      ensure
        Secure.zeroize(em)
      end
    end

    # RFC 8017 section 7.1.2 step 3: EM = 0x00 || maskedSeed || maskedDB. Both
    # halves are unmasked with MGF1, the label hash is checked, and the message
    # is everything after the 0x01 separator. Each failure has its own message
    # rather than the single "decryption error" of the RFC, because this is a
    # library and the caller benefits from knowing which check rejected the
    # stanza.
    private def self.oaep_decode(k : Int32, em : Bytes, label : String) : Bytes
      # k < 2 * hLen + 2 leaves no room for the label hash, separator and seed,
      # which cannot happen for a modulus the size checks above accepted.
      raise Error.new("RSA OAEP modulus is too small for SHA-256") if k < 2 * HASH_LEN + 2
      raise Error.new("RSA OAEP leading byte is not zero") unless em[0] == 0_u8

      masked_seed = em[1, HASH_LEN]
      masked_db = em[1 + HASH_LEN, k - 1 - HASH_LEN]

      seed_mask = mgf1(masked_db, HASH_LEN)
      seed = xor(masked_seed, seed_mask)
      db_mask = mgf1(seed, masked_db.size)
      db = xor(masked_db, db_mask)

      begin
        unless ConstantTime.eq(db[0, HASH_LEN], SHA256.digest(label.to_slice))
          raise Error.new("RSA OAEP label hash mismatch")
        end

        # DB = lHash || PS || 0x01 || M, where PS is zero or more 0x00 bytes.
        index = HASH_LEN
        while index < db.size && db[index] == 0
          index += 1
        end
        raise Error.new("RSA OAEP separator not found") if index >= db.size || db[index] != 1_u8

        # A copy, because `db` is wiped below and the caller keeps the message.
        db[index + 1, db.size - index - 1].dup
      ensure
        Secure.zeroize(seed_mask, seed, db_mask, db)
      end
    end

    # RFC 8017 section 7.1.1 step 2: EM = 0x00 || maskedSeed || maskedDB, with
    # DB = lHash || PS || 0x01 || M and both halves masked with MGF1.
    private def self.oaep_encode(k : Int32, message : Bytes, label : String, seed : Bytes) : Bytes
      l_hash = SHA256.digest(label.to_slice)

      # DB is zero filled, so PS needs no work: only lHash, the 0x01 separator
      # and the message are written into it.
      db = Bytes.new(k - HASH_LEN - 1)
      l_hash.copy_to(db)
      db[db.size - message.size - 1] = 1_u8
      message.copy_to(db + (db.size - message.size))

      db_mask = mgf1(seed, db.size)
      masked_db = xor(db, db_mask)
      seed_mask = mgf1(masked_db, HASH_LEN)
      masked_seed = xor(seed, seed_mask)

      em = Bytes.new(k)
      masked_seed.copy_to(em + 1)
      masked_db.copy_to(em + 1 + HASH_LEN)
      Secure.zeroize(db, db_mask, masked_db, seed_mask, masked_seed)
      em
    end

    # MGF1 with SHA-256 (RFC 8017 appendix B.2.1): the hash of seed ||
    # INT_32_BE(counter) for consecutive counters, truncated to *length*.
    private def self.mgf1(seed : Bytes, length : Int32) : Bytes
      output = Bytes.new(length)
      # One input buffer for every block: only the counter changes.
      input = Bytes.new(seed.size + 4)
      seed.copy_to(input)

      counter = 0_u32
      offset = 0
      while offset < length
        IO::ByteFormat::BigEndian.encode(counter, input[seed.size, 4])
        digest = SHA256.digest(input)
        take = Math.min(HASH_LEN, length - offset)
        digest[0, take].copy_to(output + offset)
        offset += take
        counter &+= 1
      end
      output
    end

    private def self.xor(a : Bytes, b : Bytes) : Bytes
      result = Bytes.new(a.size)
      a.size.times { |i| result[i] = a[i] ^ b[i] }
      result
    end

    # base^exponent mod n, both ends of the exponentiation in plain form.
    # RFC 8017 section 5.2.2, as a left-to-right square and multiply.
    private def self.mod_pow(base : Array(UInt32), exponent : Bytes, n : Array(UInt32)) : Array(UInt32)
      len = n.size
      n0inv = mont_n0inv(n[0])
      r, r2 = mont_r_and_r2(n)
      one = Array(UInt32).new(len, 0_u32)
      one[0] = 1_u32

      # Montgomery form of base, then square and multiply on the exponent bits.
      factor = mont_mul(base, r2, n, n0inv)
      result = r
      started = false
      exponent.each do |byte|
        shift = 7
        while shift >= 0
          bit = (byte >> shift) & 1_u8
          if started
            result = mont_mul(result, result, n, n0inv)
            result = mont_mul(result, factor, n, n0inv) if bit == 1
          elsif bit == 1
            result = factor
            started = true
          end
          shift -= 1
        end
      end

      # Back to plain form: multiplying by 1 drops the R^-1 factor.
      plain = mont_mul(result, one, n, n0inv)
      wipe(r)
      wipe(r2)
      wipe(factor)
      wipe(result)
      wipe(one)
      plain
    end

    # R mod n and R^2 mod n with R = 2^(32 * len). R^2 comes from doubling R
    # mod n 32 * len times with a conditional subtraction, so nothing here needs
    # a division.
    private def self.mont_r_and_r2(n : Array(UInt32)) : {Array(UInt32), Array(UInt32)}
      len = n.size
      x = Array(UInt32).new(len, 0_u32)

      if (n[len - 1] & 0x8000_0000_u32) != 0
        # R < 2n, so R mod n is a single subtraction: R - n is the two's
        # complement of n, and every RSA modulus has its top bit set.
        carry = 1_u64
        i = 0
        while i < len
          sum = (~n[i]).to_u64 &+ carry
          x[i] = lo32(sum)
          carry = sum >> 32
          i += 1
        end
      else
        x[0] = 1_u32
        (32 * len).times { double_mod!(x, n) }
      end

      r = x.dup
      (32 * len).times { double_mod!(x, n) }
      {r, x}
    end

    # x = 2x mod n in place. x < n, so 2x < 2n and one conditional subtraction
    # of n is exact; when the doubling overflowed R the subtraction's discarded
    # borrow puts the missing R back.
    private def self.double_mod!(x : Array(UInt32), n : Array(UInt32)) : Nil
      len = n.size
      carry = 0_u32
      i = 0
      while i < len
        word = x[i]
        x[i] = (word << 1) | carry
        carry = word >> 31
        i += 1
      end

      unless carry == 0 && compare_limbs(x, n) < 0
        borrow = 0_u64
        i = 0
        while i < len
          diff = x[i].to_u64 &- n[i].to_u64 &- borrow
          x[i] = lo32(diff)
          borrow = (diff >> 32) & 1_u64
          i += 1
        end
      end
    end

    # -n[0]^-1 mod 2^32 for the Montgomery reduction (HAC 14.61). Each Newton
    # step doubles the number of correct low bits, and an odd n[0] is its own
    # inverse mod 2, so five steps reach all 32 bits.
    private def self.mont_n0inv(n0 : UInt32) : UInt32
      inverse = n0
      5.times { inverse = inverse &* (2_u32 &- n0 &* inverse) }
      0_u32 &- inverse
    end

    # CIOS Montgomery multiplication (HAC 14.36): returns a * b * R^-1 mod n,
    # already reduced. Requires a, b < n, which the callers keep. The running
    # total has two spare limbs and never needs a division.
    private def self.mont_mul(
      a : Array(UInt32),
      b : Array(UInt32),
      n : Array(UInt32),
      n0inv : UInt32,
    ) : Array(UInt32)
      len = n.size
      t = Array(UInt32).new(len + 2, 0_u32)

      i = 0
      while i < len
        # t += a * b[i]
        carry = 0_u64
        bi = b[i].to_u64
        j = 0
        while j < len
          sum = t[j].to_u64 &+ a[j].to_u64 &* bi &+ carry
          t[j] = lo32(sum)
          carry = sum >> 32
          j += 1
        end
        sum = t[len].to_u64 &+ carry
        t[len] = lo32(sum)
        t[len + 1] = t[len + 1] &+ lo32(sum >> 32)

        # m = t * n0inv mod 2^32 makes the low limb zero, so t + m * n can be
        # shifted down a limb.
        m = t[0] &* n0inv
        sum = t[0].to_u64 &+ m.to_u64 &* n[0].to_u64
        carry = sum >> 32
        j = 1
        while j < len
          sum = t[j].to_u64 &+ m.to_u64 &* n[j].to_u64 &+ carry
          t[j - 1] = lo32(sum)
          carry = sum >> 32
          j += 1
        end
        sum = t[len].to_u64 &+ carry
        t[len - 1] = lo32(sum)
        t[len] = t[len + 1] &+ lo32(sum >> 32)
        t[len + 1] = 0_u32
        i += 1
      end

      # The result is below 2n, so one conditional subtraction finishes it.
      result = t[0, len].dup
      subtract_limbs(result, n) if t[len] != 0 || compare_limbs(result, n) >= 0
      result
    end

    # Little-endian 32-bit limbs of a big-endian byte string, which is left
    # padded when len * 4 is larger than the string.
    private def self.to_limbs(bytes : Bytes, len : Int32) : Array(UInt32)
      limbs = Array(UInt32).new(len, 0_u32)
      byte_index = bytes.size - 1
      index = 0
      while byte_index >= 0 && index < len * 4
        limbs[index // 4] |= bytes[byte_index].to_u32 << ((index % 4) * 8)
        byte_index -= 1
        index += 1
      end
      limbs
    end

    # Big-endian encoding of x in exactly *size* bytes, which must not exceed
    # the encoded length of the limbs.
    private def self.to_bytes(x : Array(UInt32), size : Int32) : Bytes
      bytes = Bytes.new(size)
      position = size - 1
      index = 0
      while position >= 0
        bytes[position] = ((x[index // 4] >> ((index % 4) * 8)) & 0xFF_u32).to_u8!
        position -= 1
        index += 1
      end
      bytes
    end

    # The value without leading zero bytes, which is the SSH mpint padding.
    private def self.trim(bytes : Bytes) : Bytes
      offset = 0
      while offset < bytes.size && bytes[offset] == 0
        offset += 1
      end
      bytes[offset, bytes.size - offset]
    end

    # Compares two equally long limb arrays, least significant limb first.
    private def self.compare_limbs(a : Array(UInt32), b : Array(UInt32)) : Int32
      i = a.size - 1
      while i >= 0
        return 1 if a[i] > b[i]
        return -1 if a[i] < b[i]
        i -= 1
      end
      0
    end

    # a -= b in place, ignoring the final borrow.
    private def self.subtract_limbs(a : Array(UInt32), b : Array(UInt32)) : Nil
      borrow = 0_u64
      i = 0
      while i < a.size
        diff = a[i].to_u64 &- b[i].to_u64 &- borrow
        a[i] = lo32(diff)
        borrow = (diff >> 32) & 1_u64
        i += 1
      end
    end

    # Wipes a limb array through the same helper used for byte buffers.
    private def self.wipe(limbs : Array(UInt32)) : Nil
      Secure.zeroize(Slice.new(limbs.to_unsafe, limbs.size))
    end

    # Low 32 bits of a 64-bit accumulator.
    private def self.lo32(value : UInt64) : UInt32
      (value & 0xFFFF_FFFF_u64).to_u32!
    end
  end
end
