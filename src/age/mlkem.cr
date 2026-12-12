# Pure Crystal ML-KEM-768 (FIPS 203, August 2024).
#
# ML-KEM-768 parameter set, FIPS 203 Table 2:
#
#   k = 3, n = 256, q = 3329, eta1 = 2, eta2 = 2, du = 10, dv = 4
#   ek = 1184 bytes, dk = 2400 bytes, ciphertext = 1088 bytes, secret = 32 bytes
#
# The hash functions are the FIPS 203 section 4.1 instantiations, all from
# FIPS 202 and implemented in src/age/sha3.cr:
#
#   H = SHA3-256, G = SHA3-512, J = SHAKE256 with 32 bytes of output,
#   PRF_eta(s, b) = SHAKE256(s || b, 64 * eta), XOF(s) = SHAKE128 (streaming).
#
# The algorithms are named after FIPS 203 throughout: K-PKE.KeyGen (Algorithm
# 13), K-PKE.Encrypt (Algorithm 14), K-PKE.Decrypt (Algorithm 15),
# ML-KEM.KeyGen_internal (Algorithm 16), ML-KEM.Encaps_internal (Algorithm 17)
# and ML-KEM.Decaps (Algorithm 18), plus the NTT (Algorithms 9 and 10),
# MultiplyNTTs (Algorithm 11), SampleNTT (Algorithm 7), SamplePolyCBD
# (Algorithm 8), Compress and Decompress (Algorithms 4 and 5) and ByteEncode
# and ByteDecode (Algorithms 5 and 6).
#
# Rings: a polynomial is 256 coefficients in Z_q, always kept reduced to
# [0, q). Polynomials in the NTT domain use exactly the same representation,
# which is what ByteEncode_12 serialises.
#
# Decapsulation uses the FIPS 203 implicit rejection: the ciphertext is
# re-encrypted from the decrypted message and the result is compared with the
# received ciphertext in constant time; a mismatch silently swaps in the
# pseudorandom key J(z || c) instead of raising, so a caller never learns
# whether the ciphertext was valid.

require "./constant_time"
require "./secure"
require "./sha3"

module Age
  module MLKEM768
    # FIPS 203 Table 2.
    K  =    3
    N  =  256
    Q  = 3329
    DU =   10
    DV =    4

    ETA1 = 2
    ETA2 = 2

    SEED_SIZE          =   64
    MESSAGE_SIZE       =   32
    PUBLIC_KEY_SIZE    = 1184
    SECRET_KEY_SIZE    = 2400
    CIPHERTEXT_SIZE    = 1088
    SHARED_SECRET_SIZE =   32

    # ByteSize of one ByteEncode_12 polynomial, one ByteEncode_du polynomial
    # and one ByteEncode_dv polynomial.
    POLY_BYTES_12 = 32 * 12
    POLY_BYTES_DU = 32 * DU
    POLY_BYTES_DV = 32 * DV

    # 128^-1 mod q, the scaling factor at the end of NTT^-1 (Algorithm 10).
    INV_NTT_SCALE = 3303

    # A polynomial: 256 coefficients in Z_q, reduced to [0, q).
    alias Poly = StaticArray(Int32, N)

    ZERO_POLY = StaticArray(Int32, N).new(0)

    # zetas[i] = 17^BitRev7(i) mod q, the powers of the 256th root of unity
    # that the NTT and its inverse consume in bit-reversed order (FIPS 203
    # Appendix A). Computed once from the definition instead of being pasted
    # as 128 constants; the NTT is the only consumer and the table is public.
    ZETAS = begin
      table = StaticArray(Int32, 128).new(0)
      128.times do |i|
        exponent = bitrev7(i)
        value = 1
        exponent.times { value = value * 17 % Q }
        table[i] = value
      end
      table
    end

    # The per-pair zeta of MultiplyNTTs, FIPS 203 Algorithm 11:
    # zeta_i = zeta^(2 * BitRev7(i) + 1) mod q for i in 0..127. Since
    # ZETAS[i] = zeta^BitRev7(i), this is ZETAS[i]^2 * zeta with zeta = 17,
    # which is the primitive 256th root of unity in Z_q.
    PAIR_ZETAS = begin
      table = StaticArray(Int32, 128).new(0)
      128.times do |i|
        root = ZETAS[i]
        table[i] = root * root % Q * 17 % Q
      end
      table
    end

    # Reverse the low seven bits of *value*, the BitRev7 function used to
    # order the zeta table.
    private def self.bitrev7(value : Int32) : Int32
      reversed = 0
      7.times do |i|
        reversed = (reversed << 1) | ((value >> i) & 1)
      end
      reversed
    end

    # ==================== modular arithmetic ====================

    private def self.qadd(a : Int32, b : Int32) : Int32
      (a + b) % Q
    end

    private def self.qsub(a : Int32, b : Int32) : Int32
      (a + Q - b) % Q
    end

    private def self.qmul(a : Int32, b : Int32) : Int32
      (a * b) % Q
    end

    # Compress_d (Algorithm 4): round((2^d / q) * x) mod 2^d, with ties away
    # from zero. Written as floor(((x << d) + floor(q/2)) / q) & (2^d - 1),
    # which is the same function because q is odd, so 2^d * x / q is never a
    # half integer for x < q.
    private def self.compress(x : Int32, d : Int32) : Int32
      (((x << d) + Q // 2) // Q) & ((1 << d) - 1)
    end

    # Decompress_d (Algorithm 5): round((q / 2^d) * y).
    private def self.decompress(y : Int32, d : Int32) : Int32
      (Q * y + (1 << (d - 1))) >> d
    end

    private def self.compress_poly(poly : Poly, d : Int32) : Poly
      result = ZERO_POLY
      N.times { |i| result[i] = compress(poly[i], d) }
      result
    end

    private def self.decompress_poly(poly : Poly, d : Int32) : Poly
      result = ZERO_POLY
      N.times { |i| result[i] = decompress(poly[i], d) }
      result
    end

    private def self.poly_add(a : Poly, b : Poly) : Poly
      result = ZERO_POLY
      N.times { |i| result[i] = qadd(a[i], b[i]) }
      result
    end

    private def self.poly_sub(a : Poly, b : Poly) : Poly
      result = ZERO_POLY
      N.times { |i| result[i] = qsub(a[i], b[i]) }
      result
    end

    # ==================== encoding ====================

    # ByteEncode_d (Algorithm 5): pack 256 d-bit coefficients into 32 * d
    # bytes, least significant bit first, as FIPS 203 section 4.2.1 specifies.
    private def self.byte_encode(poly : Poly, d : Int32) : Bytes
      output = Bytes.new(32 * d)
      N.times do |i|
        value = poly[i]
        bit = i * d
        d.times do |b|
          if (value >> b) & 1 != 0
            position = bit + b
            output[position // 8] |= (1_u8 << (position % 8))
          end
        end
      end
      output
    end

    # ByteDecode_d (Algorithm 6): the inverse of `byte_encode`.
    private def self.byte_decode(bytes : Bytes, d : Int32) : Poly
      poly = ZERO_POLY
      N.times do |i|
        value = 0
        d.times do |b|
          position = i * d + b
          value |= ((bytes[position // 8].to_i32 >> (position % 8)) & 1) << b
        end
        poly[i] = value
      end
      poly
    end

    # ==================== transform ====================

    # NTT (Algorithm 9): in place negacyclic number theoretic transform over
    # the 256th roots of unity.
    private def self.ntt(poly : Poly) : Poly
      result = poly
      i = 1
      len = 128
      while len >= 2
        start = 0
        while start < N
          zeta = ZETAS[i]
          i += 1
          j = start
          while j < start + len
            t = qmul(zeta, result[j + len])
            result[j + len] = qsub(result[j], t)
            result[j] = qadd(result[j], t)
            j += 1
          end
          start += 2 * len
        end
        len //= 2
      end
      result
    end

    # NTT^-1 (Algorithm 10), including the final multiply by 128^-1 mod q.
    private def self.inv_ntt(poly : Poly) : Poly
      result = poly
      i = 127
      len = 2
      while len <= 128
        start = 0
        while start < N
          zeta = ZETAS[i]
          i -= 1
          j = start
          while j < start + len
            t = result[j]
            result[j] = qadd(t, result[j + len])
            result[j + len] = qmul(zeta, qsub(result[j + len], t))
            j += 1
          end
          start += 2 * len
        end
        len *= 2
      end
      N.times { |n| result[n] = qmul(result[n], INV_NTT_SCALE) }
      result
    end

    # MultiplyNTTs (Algorithms 11 and 12): coefficient-wise multiplication in
    # the NTT domain, where consecutive coefficient pairs are multiplied as
    # elements of Z_q[X]/(X^2 - zeta).
    private def self.multiply_ntts(f : Poly, g : Poly) : Poly
      result = ZERO_POLY
      128.times do |i|
        zeta = PAIR_ZETAS[i]
        a0 = f[2 * i]
        a1 = f[2 * i + 1]
        b0 = g[2 * i]
        b1 = g[2 * i + 1]
        result[2 * i] = qadd(qmul(a0, b0), qmul(qmul(a1, b1), zeta))
        result[2 * i + 1] = qadd(qmul(a0, b1), qmul(a1, b0))
      end
      result
    end

    # ==================== sampling ====================

    # SampleNTT (Algorithm 7): expand XOF(seed || j || i) and read 12-bit
    # candidates out of it, keeping the ones below q, until 256 coefficients
    # have been collected. The XOF is a stream, so it is squeezed in blocks and
    # continued on demand instead of guessing a fixed length.
    private def self.sample_ntt(seed : Bytes, j : Int32, i : Int32) : Poly
      xof = SHA3::SHAKE128::Context.new
      xof.update(seed)
      xof.update(j.to_u8!)
      xof.update(i.to_u8!)

      poly = ZERO_POLY
      # Three rate blocks are a multiple of 3 bytes, so no candidate ever spans
      # two squeezes.
      block = uninitialized UInt8[504]
      bytes = Slice.new(block.to_unsafe, 504)
      count = 0

      while count < N
        xof.squeeze(bytes)
        position = 0
        while position + 3 <= 504 && count < N
          b0 = bytes[position].to_i32
          b1 = bytes[position + 1].to_i32
          b2 = bytes[position + 2].to_i32
          d1 = b0 | ((b1 & 0x0f) << 8)
          d2 = (b1 >> 4) | (b2 << 4)
          if d1 < Q
            poly[count] = d1
            count += 1
          end
          break if count == N
          if d2 < Q
            poly[count] = d2
            count += 1
          end
          position += 3
        end
      end
      poly
    end

    # SamplePolyCBD (Algorithm 8): the centered binomial distribution with
    # parameter eta, reading 2 * eta bits per coefficient least significant bit
    # first out of a PRF output.
    private def self.sample_cbd(input : Bytes, eta : Int32) : Poly
      poly = ZERO_POLY
      N.times do |i|
        start = i * 2 * eta
        a = 0
        b = 0
        eta.times do |k|
          bit = start + k
          a += (input[bit // 8].to_i32 >> (bit % 8)) & 1
          bit += eta
          b += (input[bit // 8].to_i32 >> (bit % 8)) & 1
        end
        poly[i] = (a - b) % Q
      end
      poly
    end

    # PRF_eta (FIPS 203 section 4.1): SHAKE256(seed || counter, 64 * eta).
    private def self.prf(seed : Bytes, counter : Int32, eta : Int32) : Bytes
      input = Bytes.new(seed.size + 1)
      seed.copy_to(input)
      input[seed.size] = counter.to_u8!
      SHA3::SHAKE256.digest(input, 64 * eta)
    end

    # Â[i][j] = SampleNTT(XOF(rho || j || i)). The two index bytes are the
    # column and then the row, which is what FIPS 203 Algorithm 13 writes.
    private def self.matrix_entry(rho : Bytes, row : Int32, column : Int32) : Poly
      sample_ntt(rho, column, row)
    end

    # ==================== K-PKE ====================

    # K-PKE.KeyGen (Algorithm 13) with the shared secret polynomial count.
    # Returns {ek_pke, dk_pke} = {ByteEncode12(t_hat) || rho, ByteEncode12(s_hat)}.
    private def self.k_pke_keygen(d : Bytes) : {Bytes, Bytes}
      # (rho, sigma) <- G(d || k)
      input = Bytes.new(d.size + 1)
      d.copy_to(input)
      input[d.size] = K.to_u8!
      expanded = SHA3::SHA3512.digest(input)
      rho = expanded[0, 32]
      sigma = expanded[32, 32]

      # s and e are secret; their NTT images are too. Wipe them on the way out.
      s = StaticArray(Poly, K).new(ZERO_POLY)
      e = StaticArray(Poly, K).new(ZERO_POLY)
      s_hat = StaticArray(Poly, K).new(ZERO_POLY)
      e_hat = StaticArray(Poly, K).new(ZERO_POLY)
      begin
        counter = 0
        K.times do |i|
          s[i] = sample_cbd(prf(sigma, counter, ETA1), ETA1)
          counter += 1
        end
        K.times do |i|
          e[i] = sample_cbd(prf(sigma, counter, ETA1), ETA1)
          counter += 1
        end
        K.times do |i|
          s_hat[i] = ntt(s[i])
          e_hat[i] = ntt(e[i])
        end

        t_hat = StaticArray(Poly, K).new(ZERO_POLY)
        accumulator = ZERO_POLY
        K.times do |i|
          accumulator = ZERO_POLY
          K.times do |j|
            product = multiply_ntts(matrix_entry(rho, i, j), s_hat[j])
            N.times { |n| accumulator[n] = qadd(accumulator[n], product[n]) }
          end
          t_hat[i] = poly_add(accumulator, e_hat[i])
        end

        ek = Bytes.new(PUBLIC_KEY_SIZE)
        K.times { |i| byte_encode(t_hat[i], 12).copy_to(ek + i * POLY_BYTES_12) }
        rho.copy_to(ek + K * POLY_BYTES_12)

        dk = Bytes.new(K * POLY_BYTES_12)
        K.times { |i| byte_encode(s_hat[i], 12).copy_to(dk + i * POLY_BYTES_12) }
        {ek, dk}
      ensure
        K.times do |i|
          Secure.zeroize(s[i].to_slice)
          Secure.zeroize(e[i].to_slice)
          Secure.zeroize(s_hat[i].to_slice)
          Secure.zeroize(e_hat[i].to_slice)
        end
        Secure.zeroize(sigma)
      end
    end

    # K-PKE.Encrypt (Algorithm 14). *message* is the 32-byte message and
    # *randomness* the 32-byte r from G(m || H(ek)).
    private def self.k_pke_encrypt(ek_pke : Bytes, message : Bytes, randomness : Bytes) : Bytes
      t_hat = StaticArray(Poly, K).new(ZERO_POLY)
      K.times { |i| t_hat[i] = byte_decode(ek_pke[i * POLY_BYTES_12, POLY_BYTES_12], 12) }
      rho = ek_pke[K * POLY_BYTES_12, 32]

      y = StaticArray(Poly, K).new(ZERO_POLY)
      e1 = StaticArray(Poly, K).new(ZERO_POLY)
      y_hat = StaticArray(Poly, K).new(ZERO_POLY)

      counter = 0
      K.times do |i|
        y[i] = sample_cbd(prf(randomness, counter, ETA1), ETA1)
        counter += 1
      end
      K.times do |i|
        e1[i] = sample_cbd(prf(randomness, counter, ETA2), ETA2)
        counter += 1
      end
      e2 = sample_cbd(prf(randomness, counter, ETA2), ETA2)
      mu = decompress_poly(byte_decode(message, 1), 1)
      begin
        K.times { |i| y_hat[i] = ntt(y[i]) }

        u = StaticArray(Poly, K).new(ZERO_POLY)
        accumulator = ZERO_POLY
        K.times do |i|
          accumulator = ZERO_POLY
          K.times do |j|
            # u = NTT^-1(A^T * y_hat) + e1, and A^T[i][j] = A[j][i].
            product = multiply_ntts(matrix_entry(rho, j, i), y_hat[j])
            N.times { |n| accumulator[n] = qadd(accumulator[n], product[n]) }
          end
          u[i] = poly_add(inv_ntt(accumulator), e1[i])
        end

        accumulator = ZERO_POLY
        K.times do |j|
          product = multiply_ntts(t_hat[j], y_hat[j])
          N.times { |n| accumulator[n] = qadd(accumulator[n], product[n]) }
        end
        v = poly_add(poly_add(inv_ntt(accumulator), e2), mu)

        ciphertext = Bytes.new(CIPHERTEXT_SIZE)
        K.times do |i|
          byte_encode(compress_poly(u[i], DU), DU).copy_to(ciphertext + i * POLY_BYTES_DU)
        end
        byte_encode(compress_poly(v, DV), DV).copy_to(ciphertext + K * POLY_BYTES_DU)
        ciphertext
      ensure
        K.times do |i|
          Secure.zeroize(y[i].to_slice)
          Secure.zeroize(e1[i].to_slice)
          Secure.zeroize(y_hat[i].to_slice)
        end
        Secure.zeroize(e2.to_slice)
        Secure.zeroize(mu.to_slice)
      end
    end

    # K-PKE.Decrypt (Algorithm 15).
    private def self.k_pke_decrypt(dk_pke : Bytes, ciphertext : Bytes) : Poly
      s_hat = StaticArray(Poly, K).new(ZERO_POLY)
      u = StaticArray(Poly, K).new(ZERO_POLY)
      begin
        K.times do |i|
          s_hat[i] = byte_decode(dk_pke[i * POLY_BYTES_12, POLY_BYTES_12], 12)
          u[i] = decompress_poly(byte_decode(ciphertext[i * POLY_BYTES_DU, POLY_BYTES_DU], DU), DU)
        end
        v = decompress_poly(byte_decode(ciphertext[K * POLY_BYTES_DU, POLY_BYTES_DV], DV), DV)

        accumulator = ZERO_POLY
        K.times do |i|
          product = multiply_ntts(s_hat[i], ntt(u[i]))
          N.times { |n| accumulator[n] = qadd(accumulator[n], product[n]) }
        end
        # w = v' - NTT^-1(s_hat^T o NTT(u')), then Compress_1, which the
        # caller serialises with ByteEncode_1.
        w = poly_sub(v, inv_ntt(accumulator))
        compress_poly(w, 1)
      ensure
        K.times do |i|
          Secure.zeroize(s_hat[i].to_slice)
          Secure.zeroize(u[i].to_slice)
        end
      end
    end

    # ==================== ML-KEM ====================

    # ML-KEM.KeyGen_internal (Algorithm 16) from the 64-byte seed d || z.
    # Returns the encapsulation key and the expanded 2400-byte decapsulation
    # key, which is dk_pke || ek || H(ek) || z.
    def self.generate(seed : Bytes) : {Bytes, Bytes}
      unless seed.size == SEED_SIZE
        raise Error.new("ML-KEM-768 seed must be #{SEED_SIZE} bytes")
      end

      # d and z are slices of the caller's seed, so they are read but never
      # wiped here: the caller owns that buffer. The G output inside
      # k_pke_keygen is the derived secret and is wiped there.
      d = seed[0, 32]
      z = seed[32, 32]

      ek_pke, dk_pke = k_pke_keygen(d)
      ek = ek_pke
      dk = Bytes.new(SECRET_KEY_SIZE)
      dk_pke.copy_to(dk)
      ek.copy_to(dk + K * POLY_BYTES_12)
      SHA3::SHA3256.digest(ek).copy_to(dk + K * POLY_BYTES_12 + PUBLIC_KEY_SIZE)
      z.copy_to(dk + K * POLY_BYTES_12 + PUBLIC_KEY_SIZE + 32)
      {ek, dk}
    end

    # Encapasulates to *ek* with an explicitly given 32-byte message seed, so a
    # caller (or a spec) can reproduce a ciphertext exactly. ML-KEM.Encaps
    # draws that seed from the CSPRNG; see the one-argument overload.
    def self.encapsulate(ek : Bytes, seed : Bytes) : {Bytes, Bytes}
      unless ek.size == PUBLIC_KEY_SIZE
        raise Error.new("ML-KEM-768 encapsulation key must be #{PUBLIC_KEY_SIZE} bytes")
      end
      unless seed.size == MESSAGE_SIZE
        raise Error.new("ML-KEM-768 encapsulation seed must be #{MESSAGE_SIZE} bytes")
      end

      # FIPS 203 section 7.2: the modulus check on the encapsulation key.
      check_encapsulation_key(ek)

      message = seed.dup
      begin
        # (K, r) <- G(m || H(ek))
        input = Bytes.new(MESSAGE_SIZE + 32)
        message.copy_to(input)
        SHA3::SHA3256.digest(ek).copy_to(input + MESSAGE_SIZE)
        expanded = SHA3::SHA3512.digest(input)
        shared_secret = expanded[0, SHARED_SECRET_SIZE]
        randomness = expanded[SHARED_SECRET_SIZE, 32]
        ciphertext = k_pke_encrypt(ek, message, randomness)
        {ciphertext, shared_secret}
      ensure
        Secure.zeroize(message)
      end
    end

    # Encapsulation with a random message seed, FIPS 203 ML-KEM.Encaps.
    def self.encapsulate(ek : Bytes) : {Bytes, Bytes}
      encapsulate(ek, Random::Secure.random_bytes(MESSAGE_SIZE))
    end

    # ML-KEM.Decaps (Algorithm 18) with implicit rejection.
    def self.decapsulate(dk : Bytes, ciphertext : Bytes) : Bytes
      unless dk.size == SECRET_KEY_SIZE
        raise Error.new("ML-KEM-768 decapsulation key must be #{SECRET_KEY_SIZE} bytes")
      end
      unless ciphertext.size == CIPHERTEXT_SIZE
        raise Error.new("ML-KEM-768 ciphertext must be #{CIPHERTEXT_SIZE} bytes")
      end

      dk_pke = dk[0, K * POLY_BYTES_12]
      ek_pke = dk[K * POLY_BYTES_12, PUBLIC_KEY_SIZE]
      h = dk[K * POLY_BYTES_12 + PUBLIC_KEY_SIZE, 32]
      z = dk[K * POLY_BYTES_12 + PUBLIC_KEY_SIZE + 32, 32]

      message_poly = k_pke_decrypt(dk_pke, ciphertext)
      message = byte_encode(message_poly, 1)

      # (K', r') <- G(m' || h). Both halves are secret, so the buffers are
      # wiped on the way out; the returned key is a separate slice because the
      # implicit rejection below needs to select between two keys.
      input = Bytes.new(MESSAGE_SIZE + 32)
      message.copy_to(input)
      h.copy_to(input + MESSAGE_SIZE)
      expanded = SHA3::SHA3512.digest(input)
      shared_secret = expanded[0, SHARED_SECRET_SIZE]
      randomness = expanded[SHARED_SECRET_SIZE, 32].dup
      begin
        # c' <- K-PKE.Encrypt(ek, m', r') and the implicit rejection key
        # K_bar <- J(z || c).
        reencrypted = k_pke_encrypt(ek_pke, message, randomness)
        rejection_input = Bytes.new(z.size + ciphertext.size)
        z.copy_to(rejection_input)
        ciphertext.copy_to(rejection_input + z.size)
        rejection_key = SHA3::SHAKE256.digest(rejection_input, SHARED_SECRET_SIZE)

        # Constant time: compare, then replace K' with K_bar byte by byte
        # through a mask instead of branching on the comparison result.
        matched = ConstantTime.eq(reencrypted, ciphertext)
        mask = 0_u8 &- (matched ? 0_u8 : 1_u8)
        result = Bytes.new(SHARED_SECRET_SIZE)
        SHARED_SECRET_SIZE.times do |i|
          result[i] = shared_secret[i] ^ ((shared_secret[i] ^ rejection_key[i]) & mask)
        end
        result
      ensure
        Secure.zeroize(message, randomness, expanded, input)
      end
    end

    # FIPS 203 section 7.2 encapsulation key check: every 12-bit coefficient
    # must already be reduced modulo q. This only inspects public data. Callers
    # that parse an encapsulation key out of an untrusted encoding use it to
    # reject a bad key up front instead of at the first encapsulation; the size
    # must already have been checked.
    def self.check_encapsulation_key(ek : Bytes) : Nil
      K.times do |i|
        poly = byte_decode(ek[i * POLY_BYTES_12, POLY_BYTES_12], 12)
        N.times do |n|
          if poly[n] >= Q
            raise Error.new("ML-KEM-768 encapsulation key coefficient is not reduced")
          end
        end
      end
    end
  end
end
