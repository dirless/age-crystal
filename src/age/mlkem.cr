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

    # Everything below that touches secret coefficients is branch-free and
    # division-free: reductions are a multiply and a shift, or a subtraction
    # followed by a mask-selected correction. Signed right shift of an Int32 is
    # arithmetic, so `x >> 31` is 0 or -1 and works as a mask.

    # Floor division by Q without a division instruction. M = ceil(2^36 / Q),
    # and M * Q - 2^36 < Q, so (x * M) >> 36 is exactly floor(x / Q) for every
    # 0 <= x < 2^24 (the error term is x * (M * Q - 2^36) < 2^24 * 2^12 = 2^36).
    DIV_Q_MAGIC = ((1_u64 << 36) + Q - 1) // Q

    # floor(x / Q) for 0 <= x < 2^24. Public so the specs can check it.
    def self.div_q(x : UInt32) : UInt32
      ((x.to_u64 &* DIV_Q_MAGIC) >> 36).to_u32!
    end

    # x mod Q for 0 <= x < 2^24, in [0, Q).
    def self.reduce(x : UInt32) : Int32
      (x &- div_q(x) &* Q).to_i32!
    end

    # (a + b) mod Q for a, b in [0, Q).
    private def self.qadd(a : Int32, b : Int32) : Int32
      sum = a &+ b &- Q
      sum &+ ((sum >> 31) & Q)
    end

    # (a - b) mod Q for a, b in [0, Q).
    private def self.qsub(a : Int32, b : Int32) : Int32
      diff = a &- b
      diff &+ ((diff >> 31) & Q)
    end

    # (a * b) mod Q for a, b in [0, Q), so a * b < 2^24.
    private def self.qmul(a : Int32, b : Int32) : Int32
      reduce((a &* b).to_u32!)
    end

    # Compress_d (Algorithm 4): round((2^d / q) * x) mod 2^d, with ties away
    # from zero. Written as floor(((x << d) + floor(q/2)) / q) & (2^d - 1),
    # which is the same function because q is odd, so 2^d * x / q is never a
    # half integer for x < q. The division is the exact multiply-and-shift
    # `div_q` (the numerator is below 2^23 for d <= 11).
    def self.compress(x : Int32, d : Int32) : Int32
      numerator = ((x << d) &+ Q // 2).to_u32!
      div_q(numerator).to_i32! & ((1 << d) - 1)
    end

    # Decompress_d (Algorithm 5): round((q / 2^d) * y).
    private def self.decompress(y : Int32, d : Int32) : Int32
      (Q &* y &+ (1 << (d - 1))) >> d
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
    # Branch-free: every coefficient bit is ORed in unconditionally, and the
    # output position depends only on the loop indices.
    private def self.byte_encode_into(poly : Poly, d : Int32, output : Bytes) : Nil
      output[0, 32 * d].fill(0_u8)
      N.times do |i|
        value = poly[i]
        bit = i * d
        d.times do |b|
          position = bit + b
          output[position // 8] |= (((value >> b) & 1).to_u8! << (position % 8))
        end
      end
    end

    private def self.byte_encode(poly : Poly, d : Int32) : Bytes
      output = Bytes.new(32 * d)
      byte_encode_into(poly, d, output)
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
          a &+= (input[bit // 8].to_i32 >> (bit % 8)) & 1
          bit += eta
          b &+= (input[bit // 8].to_i32 >> (bit % 8)) & 1
        end
        diff = a &- b
        poly[i] = diff &+ ((diff >> 31) & Q)
      end
      poly
    end

    # Marks *bytes* as public for the constant-time check in spec/ct, which
    # redefines this method to tell Valgrind that the value may be branched on.
    # It is only ever applied to values the algorithm publishes anyway (the
    # matrix seed rho, which is part of the encapsulation key). A no-op here.
    private def self.declassify(bytes : Bytes) : Nil
    end

    # Wipes local polynomial arrays and polynomials in place. A macro, because
    # a method would receive a copy and wipe that instead. Copies the compiler
    # made on the stack or in registers (a Poly passed or returned by value)
    # stay out of reach, as src/age/secure.cr documents.
    private macro wipe(*vars)
      {% for v in vars %}
        Secure.zeroize({{ v }}.to_slice)
      {% end %}
    end

    # Stores a polynomial into an existing local in place, so the local that
    # `wipe` clears in an `ensure` is the one that holds the secret.
    private macro assign(var, value)
      {{ var }}.to_slice.copy_from(({{ value }}).to_slice)
    end

    # PRF_eta (FIPS 203 section 4.1) followed by SamplePolyCBD:
    # SHAKE256(seed || counter, 64 * eta) read as a centered binomial. The seed
    # is secret, so the input buffer and the PRF output are wiped here.
    private def self.sample_prf(seed : Bytes, counter : Int32, eta : Int32) : Poly
      input = Bytes.new(seed.size + 1)
      output = Bytes.new(64 * eta)
      begin
        seed.copy_to(input)
        input[seed.size] = counter.to_u8!
        SHA3::SHAKE256.digest(input, output)
        sample_cbd(output, eta)
      ensure
        Secure.zeroize(input, output)
      end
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
      expanded = Bytes.new(64)

      # s and e are secret; their NTT images are too. Wipe them on the way out.
      s = StaticArray(Poly, K).new(ZERO_POLY)
      e = StaticArray(Poly, K).new(ZERO_POLY)
      s_hat = StaticArray(Poly, K).new(ZERO_POLY)
      e_hat = StaticArray(Poly, K).new(ZERO_POLY)
      accumulator = ZERO_POLY
      product = ZERO_POLY
      begin
        d.copy_to(input)
        input[d.size] = K.to_u8!
        SHA3::SHA3512.digest(input, expanded)
        rho = expanded[0, 32]
        sigma = expanded[32, 32]
        declassify(rho)

        counter = 0
        K.times do |i|
          s[i] = sample_prf(sigma, counter, ETA1)
          counter += 1
        end
        K.times do |i|
          e[i] = sample_prf(sigma, counter, ETA1)
          counter += 1
        end
        K.times do |i|
          s_hat[i] = ntt(s[i])
          e_hat[i] = ntt(e[i])
        end

        t_hat = StaticArray(Poly, K).new(ZERO_POLY)
        K.times do |i|
          accumulator = ZERO_POLY
          K.times do |j|
            product = multiply_ntts(matrix_entry(rho, i, j), s_hat[j])
            N.times { |n| accumulator[n] = qadd(accumulator[n], product[n]) }
          end
          t_hat[i] = poly_add(accumulator, e_hat[i])
        end

        ek = Bytes.new(PUBLIC_KEY_SIZE)
        K.times { |i| byte_encode_into(t_hat[i], 12, ek[i * POLY_BYTES_12, POLY_BYTES_12]) }
        rho.copy_to(ek + K * POLY_BYTES_12)

        dk = Bytes.new(K * POLY_BYTES_12)
        K.times { |i| byte_encode_into(s_hat[i], 12, dk[i * POLY_BYTES_12, POLY_BYTES_12]) }
        {ek, dk}
      ensure
        wipe(s, e, s_hat, e_hat, accumulator, product)
        Secure.zeroize(input, expanded)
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
      e2 = ZERO_POLY
      bits = ZERO_POLY
      mu = ZERO_POLY
      v = ZERO_POLY
      accumulator = ZERO_POLY
      product = ZERO_POLY
      compressed = ZERO_POLY
      u = StaticArray(Poly, K).new(ZERO_POLY)
      begin
        counter = 0
        K.times do |i|
          y[i] = sample_prf(randomness, counter, ETA1)
          counter += 1
        end
        K.times do |i|
          e1[i] = sample_prf(randomness, counter, ETA2)
          counter += 1
        end
        assign(e2, sample_prf(randomness, counter, ETA2))
        assign(bits, byte_decode(message, 1))
        assign(mu, decompress_poly(bits, 1))

        K.times { |i| y_hat[i] = ntt(y[i]) }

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
          compressed = compress_poly(u[i], DU)
          byte_encode_into(compressed, DU, ciphertext[i * POLY_BYTES_DU, POLY_BYTES_DU])
        end
        compressed = compress_poly(v, DV)
        byte_encode_into(compressed, DV, ciphertext[K * POLY_BYTES_DU, POLY_BYTES_DV])
        ciphertext
      ensure
        wipe(y, e1, y_hat, e2, bits, mu, v, u, accumulator, product, compressed)
      end
    end

    # K-PKE.Decrypt (Algorithm 15).
    private def self.k_pke_decrypt(dk_pke : Bytes, ciphertext : Bytes) : Poly
      s_hat = StaticArray(Poly, K).new(ZERO_POLY)
      u = StaticArray(Poly, K).new(ZERO_POLY)
      accumulator = ZERO_POLY
      product = ZERO_POLY
      w = ZERO_POLY
      begin
        K.times do |i|
          s_hat[i] = byte_decode(dk_pke[i * POLY_BYTES_12, POLY_BYTES_12], 12)
          u[i] = decompress_poly(byte_decode(ciphertext[i * POLY_BYTES_DU, POLY_BYTES_DU], DU), DU)
        end
        v = decompress_poly(byte_decode(ciphertext[K * POLY_BYTES_DU, POLY_BYTES_DV], DV), DV)

        K.times do |i|
          product = multiply_ntts(s_hat[i], ntt(u[i]))
          N.times { |n| accumulator[n] = qadd(accumulator[n], product[n]) }
        end
        # w = v' - NTT^-1(s_hat^T o NTT(u')), then Compress_1, which the
        # caller serialises with ByteEncode_1.
        assign(w, poly_sub(v, inv_ntt(accumulator)))
        compress_poly(w, 1)
      ensure
        wipe(s_hat, u, accumulator, product, w)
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
      begin
        ek = ek_pke
        dk = Bytes.new(SECRET_KEY_SIZE)
        dk_pke.copy_to(dk)
        ek.copy_to(dk + K * POLY_BYTES_12)
        SHA3::SHA3256.digest(ek).copy_to(dk + K * POLY_BYTES_12 + PUBLIC_KEY_SIZE)
        z.copy_to(dk + K * POLY_BYTES_12 + PUBLIC_KEY_SIZE + 32)
        {ek, dk}
      ensure
        Secure.zeroize(dk_pke)
      end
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
      input = Bytes.new(MESSAGE_SIZE + 32)
      expanded = Bytes.new(64)
      begin
        # (K, r) <- G(m || H(ek))
        message.copy_to(input)
        SHA3::SHA3256.digest(ek).copy_to(input + MESSAGE_SIZE)
        SHA3::SHA3512.digest(input, expanded)
        # The shared secret is returned, so it gets its own buffer and the
        # expanded block (which also holds r) can be wiped whole.
        shared_secret = expanded[0, SHARED_SECRET_SIZE].dup
        ciphertext = k_pke_encrypt(ek, message, expanded[SHARED_SECRET_SIZE, 32])
        {ciphertext, shared_secret}
      ensure
        Secure.zeroize(message, input, expanded)
      end
    end

    # Encapsulation with a random message seed, FIPS 203 ML-KEM.Encaps.
    def self.encapsulate(ek : Bytes) : {Bytes, Bytes}
      seed = Random::Secure.random_bytes(MESSAGE_SIZE)
      begin
        # The seeded overload dups and wipes its own copy of the seed, so the
        # random bytes generated here are this call's to wipe.
        encapsulate(ek, seed)
      ensure
        Secure.zeroize(seed)
      end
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

      # FIPS 203 section 7.3 decapsulation key check: H(ek) must equal the
      # stored hash. ek and h are public, so this branch is not a leak. The
      # modulus check on the embedded ek is public too. The coefficients of
      # dk_pke (the secret s vector) are deliberately not range checked:
      # section 7.3 does not ask for it and a branch on them would leak.
      unless ConstantTime.eq(SHA3::SHA3256.digest(ek_pke), h)
        raise Error.new("ML-KEM-768 decapsulation key hash does not match its encapsulation key")
      end
      check_encapsulation_key(ek_pke)

      message_poly = ZERO_POLY
      message = Bytes.new(MESSAGE_SIZE)
      # (K', r') <- G(m' || h). Both halves are secret, so the buffers are
      # wiped on the way out; the returned key is a separate slice because the
      # implicit rejection below needs to select between two keys.
      input = Bytes.new(MESSAGE_SIZE + 32)
      expanded = Bytes.new(64)
      rejection_input = Bytes.new(z.size + ciphertext.size)
      rejection_key = Bytes.new(SHARED_SECRET_SIZE)
      begin
        assign(message_poly, k_pke_decrypt(dk_pke, ciphertext))
        byte_encode_into(message_poly, 1, message)

        message.copy_to(input)
        h.copy_to(input + MESSAGE_SIZE)
        SHA3::SHA3512.digest(input, expanded)
        shared_secret = expanded[0, SHARED_SECRET_SIZE]

        # c' <- K-PKE.Encrypt(ek, m', r') and the implicit rejection key
        # K_bar <- J(z || c).
        z.copy_to(rejection_input)
        ciphertext.copy_to(rejection_input + z.size)
        SHA3::SHAKE256.digest(rejection_input, rejection_key)

        reencrypted = k_pke_encrypt(ek_pke, message, expanded[SHARED_SECRET_SIZE, 32])
        begin
          # Constant time: compare, then replace K' with K_bar byte by byte
          # through a mask. `eq_mask` is 0xFF on a match, so the rejection mask
          # is its complement; no branch ever sees the comparison result.
          reject = ~ConstantTime.eq_mask(reencrypted, ciphertext)
          result = Bytes.new(SHARED_SECRET_SIZE)
          SHARED_SECRET_SIZE.times do |i|
            result[i] = shared_secret[i] ^ ((shared_secret[i] ^ rejection_key[i]) & reject)
          end
          result
        ensure
          Secure.zeroize(reencrypted)
        end
      ensure
        wipe(message_poly)
        Secure.zeroize(message, input, expanded, rejection_input, rejection_key)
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
