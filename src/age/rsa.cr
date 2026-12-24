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
    # allows, and 8192 bits is where schoolbook arithmetic stops being worth the
    # wait. Key-size policy belongs to the caller: a 512-bit modulus can be
    # factored publicly, and this module accepts it anyway. Only ssh.cr
    # enforces a floor on the keys it hands in (2048 bits to encrypt, 1024 to
    # decrypt, like Go).
    MIN_BITS =  512
    MAX_BITS = 8192

    # Chinese remainder parameters of an RSA private key: the two primes and
    # iqmp = q^-1 mod p, in SSH mpint byte form. Decryption uses them to run
    # two half-size exponentiations instead of one full-size one.
    struct CrtParameters
      getter p : Bytes
      getter q : Bytes
      getter iqmp : Bytes

      def initialize(@p : Bytes, @q : Bytes, @iqmp : Bytes)
      end

      # The default inspect would print the primes.
      def inspect(io : IO) : Nil
        io << "#<" << self.class.name << " (secret hidden)>"
      end

      def to_s(io : IO) : Nil
        inspect(io)
      end
    end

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

      len = (k + 3) // 4
      n = to_limbs(n_bytes, len)
      # Montgomery arithmetic needs gcd(n, 2^32) = 1 (RFC 8017 section 3.1).
      # Checked before any encoding, so a raise has nothing to clean up.
      raise Error.new("RSA modulus must be odd") unless n[0].odd?

      # The seed is wiped after use only when this call generated it; a
      # caller-supplied seed stays the caller's to wipe.
      generated_seed = seed.nil?
      seed_bytes = seed || Random::Secure.random_bytes(HASH_LEN)
      raise ArgumentError.new("OAEP seed must be #{HASH_LEN} bytes") unless seed_bytes.size == HASH_LEN

      em = oaep_encode(k, message, label, seed_bytes)
      begin
        base = to_limbs(em, len)
        begin
          result = mod_pow(base, e_bytes, n)
          to_bytes(result, k)
        ensure
          wipe(result)
        end
      ensure
        # EM is the message with padding and result is its exponentiation, so
        # both go with the seed; `wipe` is the limb form of Secure.zeroize.
        Secure.zeroize(em)
        wipe(base)
        Secure.zeroize(seed_bytes) if generated_seed
      end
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
      crt : CrtParameters? = nil,
    ) : Bytes
      n_bytes = trim(modulus)
      raise Error.new("RSA modulus is zero") if n_bytes.empty?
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
      # The private exponent is secret: it is parsed straight into a fixed
      # modulus-width limb array, never trimmed by an early-exit scan.
      d, d_overflow = to_fixed_limbs(private_exponent, len)
      c = to_limbs(ciphertext, len)
      begin
        # Fold every limb before branching so the all-zero check does not
        # depend on where the first nonzero byte of d sits. Both checks are
        # malformed-key outcomes that surface as errors, so the flag is
        # declassified for the constant-time harness.
        d_acc = 0_u32
        d.each { |limb| d_acc |= limb }
        zero_flag = 1_u8 &- nonzero_byte(d_acc)
        raise Error.new("RSA private exponent is zero") if declassified_flag(zero_flag) != 0_u8
        raise Error.new("RSA private exponent is larger than its modulus") if declassified_flag(nonzero_byte(d_overflow.to_u32)) != 0_u8

        raise Error.new("RSA modulus must be odd") unless n[0].odd?
        # RSAEP is defined for 0 <= c < n, and a ciphertext at or above the
        # modulus can only come from a corrupted or hostile stanza.
        raise Error.new("RSA ciphertext is out of range") if compare_limbs(c, n) >= 0

        # The CRT hint is only used when it provably describes this modulus.
        # Exporters disagree about iqmp (q^-1 mod p) versus p^-1 mod q and
        # sometimes swap the primes, and a wrong hint would turn a valid key
        # into a misleading OAEP failure, so an inconsistent hint falls back to
        # the plain private exponentiation.
        m = if parameters = crt
              if crt_matches?(n, parameters)
                crt_mod_pow(c, d, n, parameters)
              else
                mod_pow_secret(c, d, n)
              end
            else
              mod_pow_secret(c, d, n)
            end
        begin
          em = to_bytes(m, k)
          # em stays tracked as secret through OAEP decoding; only the uniform
          # validity outcome and the public message length are declassified
          # there.
        ensure
          wipe(m)
        end
      ensure
        wipe(n)
        wipe(d)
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
    # is everything after the 0x01 separator. Every check runs unconditionally,
    # the separator search scans the whole block with mask arithmetic, and all
    # failures collapse into one message at the end. Distinct errors or an early
    # exit would be a Manger-style decryption oracle (RFC 8017 section 7.1.2
    # note on a single "decryption error"). Only the message length, which the
    # caller learns anyway from the result, depends on the separator position.
    private def self.oaep_decode(k : Int32, em : Bytes, label : String) : Bytes
      # k < 2 * hLen + 2 leaves no room for the label hash, separator and seed,
      # which cannot happen for a modulus the size checks above accepted. k is
      # public, so this is not an oracle.
      raise Error.new("RSA OAEP modulus is too small for SHA-256") if k < 2 * HASH_LEN + 2

      masked_seed = em[1, HASH_LEN]
      masked_db = em[1 + HASH_LEN, k - 1 - HASH_LEN]

      seed_mask = Bytes.new(HASH_LEN)
      mgf1(masked_db, seed_mask)
      seed = xor(masked_seed, seed_mask)
      db_mask = Bytes.new(masked_db.size)
      mgf1(seed, db_mask)
      db = xor(masked_db, db_mask)

      begin
        # 0xFF while everything is valid, 0x00 once any check fails.
        valid = zero_mask(em[0])
        valid &= ConstantTime.eq_mask(db[0, HASH_LEN], SHA256.digest(label.to_slice))

        # DB = lHash || PS || 0x01 || M, where PS is zero or more 0x00 bytes.
        # Scan all of it: the first 0x01 is the separator, and any byte before
        # it must be zero.
        found = 0_u8
        index = 0
        (HASH_LEN...db.size).each do |i|
          byte = db[i]
          is_one = zero_mask(byte ^ 1_u8)
          is_zero = zero_mask(byte)
          first = is_one & ~found
          # Select i when this is the first separator, otherwise keep index.
          first32 = 0_i32 &- (first & 1_u8).to_i32
          index = (i & first32) | (index & ~first32)
          # A byte that is neither 0 nor 1 before the separator is invalid.
          valid &= found | is_one | is_zero
          found |= is_one
        end
        valid &= found

        raise Error.new("RSA OAEP decryption error") if declassified_flag(valid) == 0_u8

        # The message length is public: the caller sees the returned message
        # length. Declassify the separator position before the bounds check and
        # slice so only documented outcomes stop being tracked by memcheck.
        # `index` is secret, so a checked `+ 1` would branch on its overflow
        # flag before the declassify below. The wrap cannot happen: a valid
        # block has its separator at an index in HASH_LEN...db.size.
        start = declassified_int32(index &+ 1)
        # A copy, because `db` is wiped below and the caller keeps the message.
        db[start, db.size - start].dup
      ensure
        Secure.zeroize(seed_mask, seed, db_mask, db)
      end
    end

    # 0xFF when *byte* is zero, 0x00 otherwise, without a branch.
    private def self.zero_mask(byte : UInt8) : UInt8
      ((byte.to_u32 &- 1_u32) >> 8).to_u8!
    end

    # RFC 8017 section 7.1.1 step 2: EM = 0x00 || maskedSeed || maskedDB, with
    # DB = lHash || PS || 0x01 || M and both halves masked with MGF1.
    private def self.oaep_encode(k : Int32, message : Bytes, label : String, seed : Bytes) : Bytes
      l_hash = SHA256.digest(label.to_slice)

      # DB is zero filled, so PS needs no work: only lHash, the 0x01 separator
      # and the message are written into it.
      db = Bytes.new(k - HASH_LEN - 1)
      db_mask = Bytes.new(db.size)
      seed_mask = Bytes.new(HASH_LEN)
      begin
        l_hash.copy_to(db)
        db[db.size - message.size - 1] = 1_u8
        message.copy_to(db + (db.size - message.size))

        mgf1(seed, db_mask)
        masked_db = xor(db, db_mask)
        mgf1(masked_db, seed_mask)
        masked_seed = xor(seed, seed_mask)

        em = Bytes.new(k)
        masked_seed.copy_to(em + 1)
        masked_db.copy_to(em + 1 + HASH_LEN)
        em
      ensure
        Secure.zeroize(db, db_mask, masked_db, seed_mask, masked_seed)
      end
    end

    # MGF1 with SHA-256 (RFC 8017 appendix B.2.1): the hash of seed ||
    # INT_32_BE(counter) for consecutive counters, written into *output*. The
    # seed is absorbed into a context once and cloned per block, so the seed is
    # not re-hashed and the digest goes straight into the caller's buffer.
    private def self.mgf1(seed : Bytes, output : Bytes) : Nil
      base = SHA256::Context.new
      counter = 0_u32
      offset = 0
      counter_bytes = StaticArray(UInt8, 4).new(0_u8)
      full_block = StaticArray(UInt8, 32).new(0_u8)

      begin
        base.update(seed)
        while offset < output.size
          counter_bytes[0] = (counter >> 24).to_u8!
          counter_bytes[1] = (counter >> 16).to_u8!
          counter_bytes[2] = (counter >> 8).to_u8!
          counter_bytes[3] = counter.to_u8!
          take = Math.min(HASH_LEN, output.size - offset)
          context = base.dup
          begin
            context.update(counter_bytes.to_slice)
            if take == HASH_LEN
              context.final(output[offset, HASH_LEN])
            else
              context.final(full_block.to_slice)
              full_block.to_slice[0, take].copy_to(output + offset)
            end
          ensure
            context.wipe
          end
          offset += take
          counter &+= 1
        end
      ensure
        # The absorbed seed (or masked DB) lives in base and in every clone of
        # it, and full_block carries a whole digest out of the short block.
        base.wipe
        Secure.zeroize(full_block.to_slice)
      end
      nil
    end

    private def self.xor(a : Bytes, b : Bytes) : Bytes
      result = Bytes.new(a.size)
      a.size.times { |i| result[i] = a[i] ^ b[i] }
      result
    end

    # Largest modulus this module accepts as limbs: 8192 bits / 32.
    private MAX_LIMBS     = 256
    private SCRATCH_LIMBS = 258

    # base^exponent mod n for a public exponent, both ends in plain form.
    # RFC 8017 section 5.2.2, as a left-to-right square and multiply. The
    # branches follow the exponent bits, which is safe because the encryption
    # exponent is public.
    private def self.mod_pow(base : Array(UInt32), exponent : Bytes, n : Array(UInt32)) : Array(UInt32)
      len = n.size
      n0inv = mont_n0inv(n[0])
      n_s = limb_slice(n)
      scratch = StaticArray(UInt32, SCRATCH_LIMBS).new(0_u32)
      t = scratch.to_slice[0, len + 2]
      begin
        r, r2 = mont_r_and_r2(n, public: true)

        # Montgomery form of base, then square and multiply on the exponent bits.
        factor = Array(UInt32).new(len, 0_u32)
        tmp = Array(UInt32).new(len, 0_u32)
        mont_mul(limb_slice(base), limb_slice(r2), n_s, n0inv, t, limb_slice(factor))
        result = r.dup
        started = false
        exponent.each do |byte|
          shift = 7
          while shift >= 0
            bit = (byte >> shift) & 1_u8
            if started
              mont_mul(limb_slice(result), limb_slice(result), n_s, n0inv, t, limb_slice(tmp))
              result, tmp = tmp, result
              if bit == 1
                mont_mul(limb_slice(result), limb_slice(factor), n_s, n0inv, t, limb_slice(tmp))
                result, tmp = tmp, result
              end
            elsif bit == 1
              # Copy rather than alias, so the later result/tmp swap never
              # overwrites the factor buffer.
              i = 0
              while i < len
                result[i] = factor[i]
                i += 1
              end
              started = true
            end
            shift -= 1
          end
        end

        # Back to plain form: multiplying by 1 drops the R^-1 factor.
        one = Array(UInt32).new(len, 0_u32)
        one[0] = 1_u32
        plain = Array(UInt32).new(len, 0_u32)
        mont_mul(limb_slice(result), limb_slice(one), n_s, n0inv, t, limb_slice(plain))
        plain
      ensure
        wipe(r)
        wipe(r2)
        wipe(factor)
        wipe(result)
        wipe(tmp)
        wipe(one)
        Secure.zeroize(scratch.to_slice)
      end
    end

    # All-ones when *a* equals *b*, all-zeros otherwise, without a branch.
    private def self.eq_mask(a : UInt32, b : UInt32) : UInt32
      d = a ^ b
      nz = (d | (0_u32 &- d)) >> 31
      0_u32 &- (1_u32 &- nz)
    end

    # Returns *mask* after a volatile store and load through a stack slot, so
    # LLVM cannot see its value. Without this, a mask built from a secret
    # borrow or carry can be turned into a branch that skips the masked select
    # entirely, which memcheck reports as a conditional jump on secret data.
    private def self.opaque_mask(mask : UInt32) : UInt32
      slot = mask
      Atomic::Ops.store(pointerof(slot), mask, :monotonic, true)
      Atomic::Ops.load(pointerof(slot), :monotonic, true)
    end

    # A Slice over the storage of a limb array, for the pointer-based mont_mul.
    private def self.limb_slice(a : Array(UInt32)) : Slice(UInt32)
      Slice.new(a.to_unsafe, a.size)
    end

    # base^exponent mod n for a secret exponent. A fixed 4-bit window over the
    # full modulus width runs the same squarings and multiplications whatever
    # the exponent is, the table lookup reads every entry through a mask, and
    # the final reduction is a masked select, so no branch depends on d.
    # *exponent* is the fixed modulus-width limb array produced by
    # `to_fixed_limbs`, so the window loop reads every nibble without padding,
    # copying, or guessing the exponent's bit length.
    private def self.mod_pow_secret(base : Array(UInt32), exponent : Array(UInt32), n : Array(UInt32),
                                    windows : Int32? = nil) : Array(UInt32)
      len = n.size
      window_count = windows || (len * 8)
      raise Error.new("RSA private exponent width does not match its modulus") unless exponent.size * 8 == window_count
      n0inv = mont_n0inv(n[0])
      n_s = limb_slice(n)
      scratch = StaticArray(UInt32, SCRATCH_LIMBS).new(0_u32)
      t = scratch.to_slice[0, len + 2]

      table = Array(Array(UInt32)).new(16)
      begin
        r, r2 = mont_r_and_r2(n)

        # 16-entry table of factor^i in Montgomery form.
        factor = Array(UInt32).new(len, 0_u32)
        mont_mul(limb_slice(base), limb_slice(r2), n_s, n0inv, t, limb_slice(factor))
        table << r.dup
        table << factor.dup
        index = 2
        while index < 16
          slot = Array(UInt32).new(len, 0_u32)
          mont_mul(limb_slice(table[index - 1]), limb_slice(factor), n_s, n0inv, t, limb_slice(slot))
          table << slot
          index += 1
        end

        result = r.dup
        tmp = Array(UInt32).new(len, 0_u32)
        selected = Array(UInt32).new(len, 0_u32)

        window = 0
        while window < window_count
          # Read the exponent MSB first, one nibble per window.
          limb_index = exponent.size - 1 - (window >> 3)
          shift = (7 - (window & 7)) * 4
          digit = ((exponent[limb_index] >> shift) & 0x0F_u32).to_u8!

          4.times do
            mont_mul(limb_slice(result), limb_slice(result), n_s, n0inv, t, limb_slice(tmp))
            result, tmp = tmp, result
          end

          # Read all 16 entries and keep the one that matches, with no branch.
          i = 0
          while i < len
            selected[i] = 0_u32
            i += 1
          end
          candidate = 0
          while candidate < 16
            mask = eq_mask(candidate.to_u32, digit.to_u32)
            mask_slot = mask
            Atomic::Ops.store(pointerof(mask_slot), mask, :monotonic, true)
            mask = Atomic::Ops.load(pointerof(mask_slot), :monotonic, true)
            i = 0
            while i < len
              selected[i] = (selected[i] & ~mask) | (table[candidate][i] & mask)
              i += 1
            end
            candidate += 1
          end

          mont_mul(limb_slice(result), limb_slice(selected), n_s, n0inv, t, limb_slice(tmp))
          result, tmp = tmp, result
          window += 1
        end

        # Back to plain form: multiplying by 1 drops the R^-1 factor.
        one = Array(UInt32).new(len, 0_u32)
        one[0] = 1_u32
        plain = Array(UInt32).new(len, 0_u32)
        mont_mul(limb_slice(result), limb_slice(one), n_s, n0inv, t, limb_slice(plain))
        plain
      ensure
        wipe(r)
        wipe(r2)
        wipe(factor)
        wipe(result)
        wipe(tmp)
        wipe(selected)
        wipe(one)
        table.each { |memo| wipe(memo) }
        Secure.zeroize(scratch.to_slice)
      end
    end

    # Whether a CRT hint really belongs to *n*: the primes multiply back to the
    # modulus and iqmp is q^-1 mod p, not the p^-1 mod q that some exporters
    # write. The primes and iqmp are parsed into fixed half-width limb arrays
    # with no early-exit scan on leading zero bytes. Every check folds its
    # result into a mask, so no branch follows the secret primes; the final
    # combined validity bit is declassified because a malformed key hint is a
    # key-file outcome, not a secret.
    private def self.crt_matches?(n : Array(UInt32), crt : CrtParameters) : Bool
      len_p = (n.size + 1) // 2
      p, p_overflow = to_fixed_limbs(crt.p, len_p)
      q, q_overflow = to_fixed_limbs(crt.q, len_p)
      iqmp, iqmp_overflow = to_fixed_limbs(crt.iqmp, len_p)
      begin
        fits = eq_mask((p_overflow | q_overflow | iqmp_overflow).to_u32, 0_u32)
        primes = primes_match?(p, q, n)
        iq = iqmp_matches?(p, q, iqmp)
        valid = fits & primes & iq
        declassified_flag((valid & 1_u32).to_u8!) != 0_u8
      ensure
        wipe(p)
        wipe(q)
        wipe(iqmp)
      end
    end

    # Whether the two primes multiply back to *n*, as an all-ones or all-zeros
    # mask.
    private def self.primes_match?(p : Array(UInt32), q : Array(UInt32), n : Array(UInt32)) : UInt32
      product = mul_limbs(p, q)
      result = product_matches?(product, n)
      wipe(product)
      result
    end

    # Whether q * iqmp is 1 modulo p, which is the only reading of iqmp that
    # makes the recombination step below correct. Every limb is folded into one
    # difference accumulator (and the iqmp < p comparison into a borrow chain),
    # and the result is returned as an all-ones or all-zeros mask.
    private def self.iqmp_matches?(p : Array(UInt32), q : Array(UInt32), iqmp : Array(UInt32)) : UInt32
      # iqmp < p exactly when iqmp - p borrows out of the top limb.
      borrow = 0_u64
      i = 0
      while i < p.size
        borrow = ((iqmp[i].to_u64 &- p[i].to_u64 &- borrow) >> 32) & 1_u64
        i += 1
      end
      diff = (1_u32 &- borrow.to_u32)

      wide = mul_limbs(q, iqmp)
      begin
        residue = reduce_mod(wide, p)
      ensure
        wipe(wide)
      end
      begin
        diff |= residue[0] ^ 1_u32
        i = 1
        while i < residue.size
          diff |= residue[i]
          i += 1
        end
      ensure
        wipe(residue)
      end
      eq_mask(diff, 0_u32)
    end

    # All ones when the wide product of the two CRT primes equals *n*, all
    # zeros otherwise. Differences accumulate over every limb.
    private def self.product_matches?(product : Array(UInt32), n : Array(UInt32)) : UInt32
      diff = 0_u32
      i = 0
      limit = Math.max(n.size, product.size)
      while i < limit
        a = i < product.size ? product[i] : 0_u32
        b = i < n.size ? n[i] : 0_u32
        diff |= a ^ b
        i += 1
      end
      eq_mask(diff, 0_u32)
    end

    # Full schoolbook product of two limb arrays, as wide as both together.
    private def self.mul_limbs(a : Array(UInt32), b : Array(UInt32)) : Array(UInt32)
      product = Array(UInt32).new(a.size + b.size, 0_u32)
      i = 0
      while i < a.size
        carry = 0_u64
        ai = a[i].to_u64
        j = 0
        while j < b.size
          sum = product[i + j].to_u64 &+ ai &* b[j].to_u64 &+ carry
          product[i + j] = lo32(sum)
          carry = sum >> 32
          j += 1
        end
        product[i + b.size] = product[i + b.size] &+ carry.to_u32!
        i += 1
      end
      product
    end

    # c^d mod n through the Chinese remainder theorem. Two exponentiations with
    # half-size moduli do about half the work of one full-size exponentiation,
    # and the recombination m = mq + q * ((mp - mq) * iqmp mod p) is a handful
    # of Montgomery multiplications. The reductions, the Montgomery constants and
    # the subtractive step use masked selects, so no branch compares a value
    # derived from the secret primes. p, q and iqmp come from the fixed-width
    # parse that `crt_matches?` already accepted, so they fit half-width limbs
    # and are odd; the remaining variable-time loop bounds follow the public
    # ciphertext and modulus.
    private def self.crt_mod_pow(c : Array(UInt32), exponent : Array(UInt32), n : Array(UInt32),
                                 crt : CrtParameters) : Array(UInt32)
      raise Error.new("RSA CRT parameters are empty") if crt.p.empty? || crt.q.empty? || crt.iqmp.empty?
      len_p = (n.size + 1) // 2
      scratch = StaticArray(UInt32, SCRATCH_LIMBS).new(0_u32)
      begin
        p = to_limbs(crt.p, len_p)
        q = to_limbs(crt.q, len_p)

        windows = n.size * 8
        cp = reduce_mod(c, p)
        cq = reduce_mod(c, q)
        mp = mod_pow_secret(cp, exponent, p, windows)
        mq = mod_pow_secret(cq, exponent, q, windows)

        n0inv = mont_n0inv(p[0])
        rp, r2p = mont_r_and_r2(p)
        t = scratch.to_slice[0, len_p + 2]
        p_s = limb_slice(p)
        mq_p = reduce_mod(mq, p)
        diff = mod_sub(mp, mq_p, p)
        iqmp_p = to_limbs(crt.iqmp, len_p)
        diff_m = Array(UInt32).new(len_p, 0_u32)
        iq_m = Array(UInt32).new(len_p, 0_u32)
        prod_m = Array(UInt32).new(len_p, 0_u32)
        one = Array(UInt32).new(len_p, 0_u32)
        one[0] = 1_u32
        h = Array(UInt32).new(len_p, 0_u32)
        mont_mul(limb_slice(diff), limb_slice(r2p), p_s, n0inv, t, limb_slice(diff_m))
        mont_mul(limb_slice(iqmp_p), limb_slice(r2p), p_s, n0inv, t, limb_slice(iq_m))
        mont_mul(limb_slice(diff_m), limb_slice(iq_m), p_s, n0inv, t, limb_slice(prod_m))
        mont_mul(limb_slice(prod_m), limb_slice(one), p_s, n0inv, t, limb_slice(h))

        recombine(mq, h, q, n.size)
      ensure
        wipe(p)
        wipe(q)
        wipe(cp)
        wipe(cq)
        wipe(mp)
        wipe(mq)
        wipe(mq_p)
        wipe(diff)
        wipe(iqmp_p)
        wipe(diff_m)
        wipe(iq_m)
        wipe(prod_m)
        wipe(one)
        wipe(h)
        wipe(rp)
        wipe(r2p)
        Secure.zeroize(scratch.to_slice)
      end
    end

    # a - b mod m for a, b < m, adding m back under a mask when it borrowed.
    private def self.mod_sub(a : Array(UInt32), b : Array(UInt32), m : Array(UInt32)) : Array(UInt32)
      len = m.size
      diff = Array(UInt32).new(len, 0_u32)
      borrow = 0_u64
      i = 0
      while i < len
        d = a[i].to_u64 &- b[i].to_u64 &- borrow
        diff[i] = lo32(d)
        borrow = (d >> 32) & 1_u64
        i += 1
      end
      mask = 0_u32 &- borrow.to_u32
      carry = 0_u64
      i = 0
      while i < len
        v = diff[i].to_u64 &+ (m[i] & mask).to_u64 &+ carry
        diff[i] = lo32(v)
        carry = v >> 32
        i += 1
      end
      diff
    end

    # c mod m for a c wider than m, by a fixed-length shift-and-subtract. The
    # subtraction is a masked select, so the running time does not depend on c
    # or m.
    private def self.reduce_mod(c : Array(UInt32), m : Array(UInt32)) : Array(UInt32)
      len = m.size
      rem = Array(UInt32).new(len + 1, 0_u32)
      diff = Array(UInt32).new(len + 1, 0_u32)
      bit = c.size * 32 - 1
      while bit >= 0
        carry = (c[bit >> 5] >> (bit & 31)) & 1_u32
        i = 0
        while i <= len
          nxt = rem[i] >> 31
          rem[i] = (rem[i] << 1) | carry
          carry = nxt
          i += 1
        end

        borrow = 0_u64
        i = 0
        while i <= len
          sub = i < len ? m[i].to_u64 : 0_u64
          d = rem[i].to_u64 &- sub &- borrow
          diff[i] = lo32(d)
          borrow = (d >> 32) & 1_u64
          i += 1
        end
        mask = 0_u32 &- (1_u32 &- borrow.to_u32)
        mask_slot = mask
        Atomic::Ops.store(pointerof(mask_slot), mask, :monotonic, true)
        mask = Atomic::Ops.load(pointerof(mask_slot), :monotonic, true)
        i = 0
        while i <= len
          rem[i] = (diff[i] & mask) | (rem[i] & ~mask)
          i += 1
        end
        bit -= 1
      end

      result = Array(UInt32).new(len, 0_u32)
      i = 0
      while i < len
        result[i] = rem[i]
        i += 1
      end
      wipe(rem)
      wipe(diff)
      result
    end

    # m = mq + q * h truncated to *len* limbs.
    private def self.recombine(mq : Array(UInt32), h : Array(UInt32), q : Array(UInt32),
                               len : Int32) : Array(UInt32)
      acc = Array(UInt32).new(len + 2, 0_u32)
      i = 0
      while i < h.size
        carry = 0_u64
        hi = h[i].to_u64
        j = 0
        while j < q.size
          sum = acc[i + j].to_u64 &+ hi &* q[j].to_u64 &+ carry
          acc[i + j] = lo32(sum)
          carry = sum >> 32
          j += 1
        end
        target = i + q.size
        v = acc[target].to_u64 &+ carry
        acc[target] = lo32(v)
        acc[target + 1] = acc[target + 1] &+ lo32(v >> 32)
        i += 1
      end

      carry = 0_u64
      i = 0
      while i < mq.size
        v = acc[i].to_u64 &+ mq[i].to_u64 &+ carry
        acc[i] = lo32(v)
        carry = v >> 32
        i += 1
      end
      while i < acc.size
        v = acc[i].to_u64 &+ carry
        acc[i] = lo32(v)
        carry = v >> 32
        i += 1
      end

      result = Array(UInt32).new(len, 0_u32)
      i = 0
      while i < len
        result[i] = acc[i]
        i += 1
      end
      wipe(acc)
      result
    end

    # R mod n and R^2 mod n with R = 2^(32 * len). Both come from doubling mod n
    # with a masked conditional subtraction, so nothing here needs a division.
    # With *public* false (the modulus is a secret prime) the work is the same
    # for every n: 2 * 32 * len doublings, no branch on the bits of n. With
    # *public* true the modulus is the RSA public modulus, so the shortcut for
    # a set top bit (R mod n is the two's complement of n) is allowed.
    private def self.mont_r_and_r2(n : Array(UInt32), public : Bool = false) : {Array(UInt32), Array(UInt32)}
      len = n.size
      x = Array(UInt32).new(len, 0_u32)

      if public && (n[len - 1] & 0x8000_0000_u32) != 0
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
    # borrow puts the missing R back. The subtraction is decided by a mask from
    # a borrow-only first pass and applied in a second pass, so there is no
    # branch on the comparison with n and no allocation.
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

      # Final borrow of x - n: 1 exactly when x < n (ignoring the overflow bit).
      borrow = 0_u64
      i = 0
      while i < len
        borrow = ((x[i].to_u64 &- n[i].to_u64 &- borrow) >> 32) & 1_u64
        i += 1
      end
      # Subtract unless there was no overflow and x < n.
      mask = opaque_mask(0_u32 &- (carry | (1_u32 &- borrow.to_u32)))
      borrow = 0_u64
      i = 0
      while i < len
        diff = x[i].to_u64 &- n[i].to_u64 &- borrow
        x[i] = (lo32(diff) & mask) | (x[i] & ~mask)
        borrow = (diff >> 32) & 1_u64
        i += 1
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

    # CIOS Montgomery multiplication (HAC 14.36): writes a * b * R^-1 mod n to
    # *out*, already reduced. Requires a, b < n, which the callers keep. *t* is
    # caller scratch of len + 2 limbs, so nothing here allocates, and the final
    # reduction is a masked select rather than a branch on the result.
    private def self.mont_mul(
      a : Slice(UInt32),
      b : Slice(UInt32),
      n : Slice(UInt32),
      n0inv : UInt32,
      t : Slice(UInt32),
      dst : Slice(UInt32),
    ) : Nil
      len = n.size
      ap = a.to_unsafe
      bp = b.to_unsafe
      np = n.to_unsafe
      tp = t.to_unsafe
      op = dst.to_unsafe

      i = 0
      while i <= len + 1
        tp[i] = 0_u32
        i += 1
      end

      i = 0
      while i < len
        # t += a * b[i]
        carry = 0_u64
        bi = bp[i].to_u64
        j = 0
        while j < len
          sum = tp[j].to_u64 &+ ap[j].to_u64 &* bi &+ carry
          tp[j] = lo32(sum)
          carry = sum >> 32
          j += 1
        end
        sum = tp[len].to_u64 &+ carry
        tp[len] = lo32(sum)
        tp[len + 1] = tp[len + 1] &+ lo32(sum >> 32)

        # m = t * n0inv mod 2^32 makes the low limb zero, so t + m * n can be
        # shifted down a limb.
        m = tp[0] &* n0inv
        sum = tp[0].to_u64 &+ m.to_u64 &* np[0].to_u64
        carry = sum >> 32
        j = 1
        while j < len
          sum = tp[j].to_u64 &+ m.to_u64 &* np[j].to_u64 &+ carry
          tp[j - 1] = lo32(sum)
          carry = sum >> 32
          j += 1
        end
        sum = tp[len].to_u64 &+ carry
        tp[len - 1] = lo32(sum)
        tp[len] = tp[len + 1] &+ lo32(sum >> 32)
        tp[len + 1] = 0_u32
        i += 1
      end

      # The result is below 2n, so one conditional subtraction finishes it.
      # Compute t - n over the len + 1 limbs and keep it only when it did not
      # borrow, which is the same as t >= n.
      borrow = 0_u64
      j = 0
      while j < len
        diff = tp[j].to_u64 &- np[j].to_u64 &- borrow
        op[j] = lo32(diff)
        borrow = (diff >> 32) & 1_u64
        j += 1
      end
      top = tp[len].to_u64 &- borrow
      mask = 0_u32 &- (1_u32 &- ((top >> 32) & 1_u64).to_u32)
      j = 0
      while j < len
        op[j] = (op[j] & mask) | (tp[j] & ~mask)
        j += 1
      end
      nil
    end

    # Little-endian 32-bit limbs of a big-endian byte string, which is left
    # padded when len * 4 is larger than the string and truncated from the top
    # when it is smaller. The work depends only on the lengths, never on the
    # byte values. Whole eight-byte groups decode as one UInt64, which covers
    # two limbs per group.
    private def self.to_limbs(bytes : Bytes, len : Int32) : Array(UInt32)
      limbs = Array(UInt32).new(len, 0_u32)
      src = bytes.size
      limb = 0
      while src > 0 && limb < len
        if src >= 8
          value = IO::ByteFormat::BigEndian.decode(UInt64, bytes[src - 8, 8])
          limbs[limb] = (value & 0xFFFF_FFFF_u64).to_u32!
          limbs[limb + 1] = (value >> 32).to_u32! if limb + 1 < len
          src -= 8
          limb += 2
        else
          value = 0_u64
          i = 0
          while i < src
            value = (value << 8) | bytes[i].to_u64
            i += 1
          end
          limbs[limb] = (value & 0xFFFF_FFFF_u64).to_u32!
          limbs[limb + 1] = (value >> 32).to_u32! if limb + 1 < len
          src = 0
        end
      end
      limbs
    end

    # Big-endian encoding of x in exactly *size* bytes, which must not exceed
    # the encoded length of the limbs. The inverse of the grouping above: whole
    # eight-byte groups encode from two limbs at a time.
    private def self.to_bytes(x : Array(UInt32), size : Int32) : Bytes
      bytes = Bytes.new(size)
      dst = size
      limb = 0
      while dst > 0
        lo = limb < x.size ? x[limb].to_u64 : 0_u64
        hi = limb + 1 < x.size ? x[limb + 1].to_u64 : 0_u64
        if dst >= 8
          IO::ByteFormat::BigEndian.encode(lo | (hi << 32), bytes[dst - 8, 8])
          dst -= 8
          limb += 2
        else
          value = lo | (hi << 32)
          i = dst - 1
          while i >= 0
            bytes[i] = (value & 0xFF_u64).to_u8!
            value >>= 8
            i -= 1
          end
          dst = 0
        end
      end
      bytes
    end

    # The value without leading zero bytes, which is the SSH mpint padding.
    # Only for public values (moduli, public exponents): the loop stops at the
    # first nonzero byte, so secret values go through `to_fixed_limbs` instead.
    private def self.trim(bytes : Bytes) : Bytes
      offset = 0
      while offset < bytes.size && bytes[offset] == 0
        offset += 1
      end
      bytes[offset, bytes.size - offset]
    end

    # Parses a secret big-endian byte string into exactly *len* little-endian
    # 32-bit limbs. Every byte is visited with no early exit, so the work
    # depends only on the public input length and *len*, never on the position
    # of the first nonzero byte. Bytes above the width are dropped; *overflow*
    # is the OR of them, nonzero when the value does not fit.
    private def self.to_fixed_limbs(bytes : Bytes, len : Int32) : {Array(UInt32), UInt8}
      drop = bytes.size - len * 4
      overflow = 0_u8
      i = 0
      while i < drop
        overflow |= bytes[i]
        i += 1
      end
      {to_limbs(bytes, len), overflow}
    end

    # 1 when *value* is nonzero, 0 when zero, computed without a branch so the
    # result can be declassified or masked before anything tests it.
    private def self.nonzero_byte(value : UInt32) : UInt8
      ((value | (0_u32 &- value)) >> 31).to_u8!
    end

    # Marks a value the RSA code publishes or treats as a key-validity outcome
    # as defined for the constant-time harness, which redefines this method.
    # A no-op in normal builds.
    private def self.declassify(bytes : Bytes) : Nil
    end

    # A one-byte flag passed through `declassify`, so a branch on a validation
    # outcome the caller learns from an error does not read an undefined byte
    # under Valgrind while the computation that produced it stays covered.
    private def self.declassified_flag(value : UInt8) : UInt8
      flag = Bytes.new(1)
      flag[0] = value
      declassify(flag)
      flag[0]
    end

    # A separator position or message length passed through `declassify`. The
    # caller learns the message length from the returned bytes, so this is a
    # public outcome; declassifying only it keeps the rest of OAEP decoding
    # covered while the slice bounds check does not read undefined words.
    private def self.declassified_int32(value : Int32) : Int32
      bytes = Bytes.new(4)
      bytes[0] = (value >> 24).to_u8!
      bytes[1] = (value >> 16).to_u8!
      bytes[2] = (value >> 8).to_u8!
      bytes[3] = value.to_u8!
      declassify(bytes)
      restored = (bytes[0].to_u32 << 24) |
                 (bytes[1].to_u32 << 16) |
                 (bytes[2].to_u32 << 8) |
                 bytes[3].to_u32
      restored.to_i32!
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

    # Wipes a limb array through the same helper used for byte buffers.
    private def self.wipe(limbs : Array(UInt32)?) : Nil
      return unless limbs
      Secure.zeroize(Slice.new(limbs.to_unsafe, limbs.size))
    end

    # Low 32 bits of a 64-bit accumulator.
    private def self.lo32(value : UInt64) : UInt32
      (value & 0xFFFF_FFFF_u64).to_u32!
    end
  end
end
