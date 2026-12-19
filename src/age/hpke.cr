# Pure Crystal HPKE, base mode only (RFC 9180), for the two ciphersuites the
# age specification uses:
#
#   DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + ChaCha20Poly1305
#     kem_id 0x0010, kdf_id 0x0001, aead_id 0x0003
#     Nsecret = 32, Nenc = 65, Npk = 65, Nsk = 32, Nk = 32, Nn = 12, Nt = 16
#
#   MLKEM768-X25519 + HKDF-SHA256 + ChaCha20Poly1305
#     kem_id 0x647a (draft-ietf-hpke-pq-03 section 4), kdf_id 0x0001,
#     aead_id 0x0003, Nsecret = 32, Nenc = 1120, Npk = 1216, Nsk = 32
#
#   MLKEM768-P256 + HKDF-SHA256 + ChaCha20Poly1305
#     kem_id 0x0050 (draft-ietf-hpke-pq-03, filippo.io/hpke v0.4.0), kdf_id
#     0x0001, aead_id 0x0003, Nsecret = 32, Nenc = 1153, Npk = 1249, Nsk = 32
#
# Everything is built on the shard's own primitives: Age::P256 for the DH group,
# Age::MLKEM768 and Age::X25519 for the hybrid KEM, Age::HMAC / Age::SHA256 for
# HKDF-SHA256, and Age::ChaCha20Poly1305 for the AEAD.
#
# The labelled KDF calls are RFC 9180 section 4, implemented once here so no
# caller can hand-roll a label:
#
#   LabeledExtract(salt, label, ikm) =
#       Extract(salt, "HPKE-v1" || suite_id || label || ikm)
#   LabeledExpand(prk, label, info, L) =
#       Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)
#
# with suite_id = "KEM" || I2OSP(kem_id, 2) inside a KEM, and
# "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2) everywhere
# else. The labels used below are exactly the ones the RFC names: eae_prk and
# shared_secret in DHKEM (section 4.1), dkp_prk and candidate in DeriveKeyPair
# (section 7.1.3), psk_id_hash, info_hash, secret, key, base_nonce and exp in
# the key schedule (section 5.1), and sec in Export (section 5.3).
#
# Only mode_base (0x00) is implemented, which is all age uses: explicit `info`,
# empty psk and psk_id, and the initiator knows the recipient's public key.
#
# The AEAD is used with an empty AAD, which is what every age stanza passes.
# Age::ChaCha20Poly1305 implements the RFC 8439 framing for empty associated
# data, so `seal` and `open` reject a non-empty `aad` rather than silently
# computing a different tag. That is the one place this module narrows RFC 9180.

require "./chacha20poly1305"
require "./hmac"
require "./mlkem"
require "./p256"
require "./secure"
require "./sha256"
require "./sha3"
require "./x25519"

module Age
  module HPKE
    # AEAD and KDF sizes for HKDF-SHA256 with ChaCha20Poly1305.
    NK = ChaCha20Poly1305::KEY_SIZE
    NN = ChaCha20Poly1305::NONCE_SIZE
    NT = ChaCha20Poly1305::TAG_SIZE
    NH = 32

    MODE_BASE    = 0x00
    HPKE_VERSION = "HPKE-v1"

    # ==================== KDF (RFC 9180 section 4) ====================

    # Extract(salt, ikm) for HKDF-SHA256 (RFC 5869 section 2.2). An empty salt
    # means HashLen zero bytes.
    def self.extract(salt : Bytes, ikm : Bytes) : Bytes
      key = salt.empty? ? Bytes.new(SHA256::DIGEST_SIZE) : salt
      HMAC.digest(key, ikm)
    end

    # Expand(prk, info, L) for HKDF-SHA256 (RFC 5869 section 2.3).
    #
    # This allocates one HMAC context and one 32-byte block per output block. It
    # is not on a hot path: HPKE runs once per recipient stanza, never per
    # payload chunk, so clarity wins over the allocation-free style the
    # streaming primitives use.
    def self.expand(prk : Bytes, info : Bytes, length : Int32) : Bytes
      raise Error.new("HPKE HKDF expand length must not be negative") if length < 0
      if length > 255 * SHA256::DIGEST_SIZE
        raise Error.new("HPKE HKDF expand length exceeds 255 * HashLen")
      end

      output = Bytes.new(length)
      previous = Bytes.new(0)
      written = 0
      counter = 1_u8
      begin
        while written < length
          context = HMAC::Context.new(prk)
          begin
            context.update(previous)
            context.update(info)
            context.update(counter)
            block = context.final
          ensure
            context.wipe
          end
          Secure.zeroize(previous)
          take = Math.min(SHA256::DIGEST_SIZE, length - written)
          block[0, take].copy_to(output + written)
          written += take
          previous = block
          counter &+= 1_u8
        end
      ensure
        Secure.zeroize(previous)
      end
      output
    end

    # Write "HPKE-v1" || suite_id || label || ikm into a fresh buffer.
    private def self.labeled_input(suite_id : Bytes, label : String, ikm : Bytes) : Bytes
      buffer = Bytes.new(HPKE_VERSION.bytesize + suite_id.size + label.bytesize + ikm.size)
      offset = 0
      HPKE_VERSION.to_slice.copy_to(buffer + offset)
      offset += HPKE_VERSION.bytesize
      suite_id.copy_to(buffer + offset)
      offset += suite_id.size
      label.to_slice.copy_to(buffer + offset)
      offset += label.bytesize
      ikm.copy_to(buffer + offset)
      buffer
    end

    # LabeledExtract, RFC 9180 section 4.
    def self.labeled_extract(suite_id : Bytes, salt : Bytes, label : String, ikm : Bytes) : Bytes
      input = labeled_input(suite_id, label, ikm)
      begin
        extract(salt, input)
      ensure
        Secure.zeroize(input)
      end
    end

    # LabeledExpand, RFC 9180 section 4.
    def self.labeled_expand(
      suite_id : Bytes,
      prk : Bytes,
      label : String,
      info : Bytes,
      length : Int32,
    ) : Bytes
      raise Error.new("HPKE output length does not fit in two bytes") if length > 0xFFFF
      prefix = Bytes.new(2)
      prefix[0] = (length >> 8).to_u8!
      prefix[1] = length.to_u8!
      expand(prk, prefix + labeled_input(suite_id, label, info), length)
    end

    # suite_id for the labelled calls made inside a KEM.
    def self.kem_suite_id(kem_id : Int32) : Bytes
      bytes = Bytes.new(5)
      "KEM".to_slice.copy_to(bytes)
      bytes[3] = (kem_id >> 8).to_u8!
      bytes[4] = kem_id.to_u8!
      bytes
    end

    # suite_id for the labelled calls made by the key schedule and Export.
    def self.hpke_suite_id(kem_id : Int32, kdf_id : Int32, aead_id : Int32) : Bytes
      bytes = Bytes.new(10)
      "HPKE".to_slice.copy_to(bytes)
      [kem_id, kdf_id, aead_id].each_with_index do |id, index|
        bytes[4 + 2 * index] = (id >> 8).to_u8!
        bytes[5 + 2 * index] = id.to_u8!
      end
      bytes
    end

    # Concatenate two byte strings into a fresh buffer.
    def self.concat(a : Bytes, b : Bytes) : Bytes
      joined = Bytes.new(a.size + b.size)
      a.copy_to(joined)
      b.copy_to(joined + a.size)
      joined
    end

    # ==================== key schedule and context ====================

    # KeySchedule for mode_base (RFC 9180 section 5.1):
    #
    #   psk_id_hash = LabeledExtract("", "psk_id_hash", "")
    #   info_hash   = LabeledExtract("", "info_hash", info)
    #   context     = mode || psk_id_hash || info_hash
    #   secret      = LabeledExtract(shared_secret, "secret", "")
    #   key         = LabeledExpand(secret, "key", context, Nk)
    #   base_nonce  = LabeledExpand(secret, "base_nonce", context, Nn)
    #   exporter    = LabeledExpand(secret, "exp", context, Nh)
    def self.key_schedule(suite_id : Bytes, shared_secret : Bytes, info : Bytes) : Context
      empty = Bytes.new(0)
      psk_id_hash = labeled_extract(suite_id, empty, "psk_id_hash", empty)
      info_hash = labeled_extract(suite_id, empty, "info_hash", info)
      schedule_context = Bytes.new(1 + psk_id_hash.size + info_hash.size)
      schedule_context[0] = MODE_BASE.to_u8!
      psk_id_hash.copy_to(schedule_context + 1)
      info_hash.copy_to(schedule_context + 1 + psk_id_hash.size)

      secret = labeled_extract(suite_id, shared_secret, "secret", empty)
      begin
        key = labeled_expand(suite_id, secret, "key", schedule_context, NK)
        base_nonce = labeled_expand(suite_id, secret, "base_nonce", schedule_context, NN)
        exporter_secret = labeled_expand(suite_id, secret, "exp", schedule_context, NH)
        Context.new(suite_id, key, base_nonce, exporter_secret)
      ensure
        Secure.zeroize(secret)
      end
    end

    # One-shot SealBase / OpenBase tail: derive the context, use it once, wipe
    # its key material.
    def self.seal_once(suite_id : Bytes, shared_secret : Bytes, info : Bytes, aad : Bytes, plaintext : Bytes) : Bytes
      context = key_schedule(suite_id, shared_secret, info)
      begin
        context.seal(aad, plaintext)
      ensure
        context.wipe
      end
    end

    def self.open_once(suite_id : Bytes, shared_secret : Bytes, info : Bytes, aad : Bytes, ciphertext : Bytes) : Bytes
      context = key_schedule(suite_id, shared_secret, info)
      begin
        context.open(aad, ciphertext)
      ensure
        context.wipe
      end
    end

    # An HPKE encryption context (RFC 9180 section 5.2). It owns the AEAD key,
    # the base nonce, the exporter secret and the sequence number, so one
    # context can seal or open several messages in order.
    class Context
      getter key : Bytes
      getter base_nonce : Bytes
      getter exporter_secret : Bytes
      getter sequence : UInt64

      @suite_id : Bytes
      @wiped = false

      def initialize(@suite_id : Bytes, @key : Bytes, @base_nonce : Bytes, @exporter_secret : Bytes)
        @sequence = 0_u64
      end

      # Overwrites the AEAD key, base nonce and exporter secret. Call it when
      # the context is finished. Every later `seal`, `open` or `export` raises
      # Age::Error: the zeroed buffers are still a valid key, just one that
      # everybody knows. Idempotent.
      def wipe : Nil
        @wiped = true
        Secure.zeroize(@key, @base_nonce, @exporter_secret)
      end

      # ContextS.Seal: AEAD seal with the sequence nonce, then advance.
      def seal(aad : Bytes, plaintext : Bytes) : Bytes
        check_usable
        reject_aad(aad)
        ciphertext = ChaCha20Poly1305.encrypt(@key, nonce, plaintext)
        advance
        ciphertext
      end

      # ContextR.Open: AEAD open with the sequence nonce, then advance.
      def open(aad : Bytes, ciphertext : Bytes) : Bytes
        check_usable
        reject_aad(aad)
        plaintext = ChaCha20Poly1305.decrypt(@key, nonce, ciphertext)
        advance
        plaintext
      end

      # Context.Export (RFC 9180 section 5.3):
      # LabeledExpand(exporter_secret, "sec", exporter_context, L).
      def export(exporter_context : Bytes, length : Int32) : Bytes
        check_usable
        HPKE.labeled_expand(@suite_id, @exporter_secret, "sec", exporter_context, length)
      end

      # The default inspect would print the key, nonce and exporter secret.
      def inspect(io : IO) : Nil
        io << "#<" << self.class.name << " (secret hidden)>"
      end

      def to_s(io : IO) : Nil
        inspect(io)
      end

      private def check_usable : Nil
        raise Error.new("HPKE context has been wiped") if @wiped
      end

      # Age::ChaCha20Poly1305 implements the RFC 8439 AEAD framing for empty
      # associated data only, which is what every age stanza uses. Refusing a
      # non-empty AAD keeps this from silently computing a tag over different
      # bytes than the caller thinks.
      private def reject_aad(aad : Bytes) : Nil
        return if aad.empty?
        raise Error.new("HPKE associated data is not supported by this AEAD implementation")
      end

      # ComputeNonce (RFC 9180 section 5.2): base_nonce XOR I2OSP(seq, Nn).
      # The nonce is 12 bytes, so the 8 low bytes of the counter are enough:
      # the leading four nonce bytes stay zero before the XOR.
      private def nonce : Bytes
        result = Bytes.new(NN)
        sequence = @sequence
        8.times { |i| result[NN - 1 - i] = (sequence >> (8 * i)).to_u8! }
        NN.times { |i| result[i] ^= @base_nonce[i] }
        result
      end

      # IncrementSeq. The sequence number is kept in a UInt64, which is smaller
      # than the 96-bit nonce space, so its own maximum is the limit that can be
      # reached; refusing to advance past it still satisfies RFC 9180's rule
      # that the context must fail rather than reuse a nonce.
      private def advance : Nil
        raise Error.new("HPKE sequence number exhausted") if @sequence == UInt64::MAX
        @sequence &+= 1
      end
    end

    # ==================== DHKEM(P-256, HKDF-SHA256) ====================

    # DHKEM(P-256, HKDF-SHA256), RFC 9180 section 7.1, used with HKDF-SHA256
    # and ChaCha20Poly1305.
    module P256Suite
      KEM_ID  = 0x0010
      KDF_ID  = 0x0001
      AEAD_ID = 0x0003

      NSECRET = 32
      NENC    = 65
      NPK     = 65
      NSK     = 32

      # The curve order, for the DeriveKeyPair rejection loop.
      ORDER = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"

      def self.suite_id : Bytes
        HPKE.hpke_suite_id(KEM_ID, KDF_ID, AEAD_ID)
      end

      def self.kem_suite_id : Bytes
        HPKE.kem_suite_id(KEM_ID)
      end

      # ExtractAndExpand, RFC 9180 section 4.1.
      private def self.extract_and_expand(dh : Bytes, kem_context : Bytes) : Bytes
        eae_prk = HPKE.labeled_extract(kem_suite_id, Bytes.new(0), "eae_prk", dh)
        begin
          HPKE.labeled_expand(kem_suite_id, eae_prk, "shared_secret", kem_context, NSECRET)
        ensure
          Secure.zeroize(eae_prk)
          Secure.zeroize(dh)
        end
      end

      # Encap, RFC 9180 section 4.1: returns {shared secret, enc} where enc is
      # the 65-byte uncompressed encoding of the ephemeral public key.
      #
      # With an explicit *ephemeral_private* the encapsulation is deterministic,
      # which is how the RFC test vectors are reproduced; the one-argument form
      # draws a fresh key pair from the CSPRNG.
      def self.encap(recipient : Bytes, ephemeral_private : Bytes? = nil,
                     pk_recipient : Bytes? = nil) : {Bytes, Bytes}
        # pkR is deserialized to a point and serialised again uncompressed, as
        # RFC 9180 section 7.1.1 requires for SerializePublicKey. A caller that
        # already holds that encoding passes it in and skips the repeat.
        # A caller-supplied pk_recipient is normalised too: a 33-byte compressed
        # key would otherwise enter kem_context as is and silently break
        # interop. decompress returns a validated 65-byte copy for either form.
        pk = Age::P256.decompress(pk_recipient || recipient)

        generated = ephemeral_private.nil?
        private_key : Bytes
        enc : Bytes
        if ephemeral = ephemeral_private
          private_key = ephemeral
          enc = Age::P256.uncompressed_from_private(ephemeral)
        else
          private_key, enc = Age::P256.generate_keypair_uncompressed
        end
        begin
          raise Error.new("HPKE P-256 encapsulated key must be #{NENC} bytes") unless enc.size == NENC

          dh = Age::P256.shared_secret(private_key, pk)
          shared_secret = extract_and_expand(dh, HPKE.concat(enc, pk))
          {shared_secret, enc}
        ensure
          # Only wipe the ephemeral scalar when this call generated it; an
          # explicitly supplied one belongs to the caller. dh is wiped again
          # here (extract_and_expand already did on its own path) so a raise
          # before or inside it cannot leave the ECDH secret behind.
          Secure.zeroize(dh)
          Secure.zeroize(private_key) if generated
        end
      end

      # Decap, RFC 9180 section 4.1.
      def self.decap(enc : Bytes, private_key : Bytes, pk_recipient : Bytes? = nil) : Bytes
        unless enc.size == NENC
          raise Error.new("HPKE P-256 encapsulated key must be #{NENC} bytes")
        end
        # DeserializePublicKey validates the point; the encoded form is kept
        # byte for byte because it is part of the KEM context.
        pk_ephemeral = Age::P256.decompress(enc)
        # A caller whose private key never changes hands the uncompressed
        # recipient encoding in, which saves a scalar multiplication and a
        # decompression on every decapsulation.
        pk = if given = pk_recipient
               Age::P256.decompress(given)
             else
               Age::P256.decompress(Age::P256.public_from_private(private_key))
             end
        dh = Age::P256.shared_secret(private_key, pk_ephemeral)
        extract_and_expand(dh, HPKE.concat(enc, pk))
      end

      # DeriveKeyPair, RFC 9180 section 7.1.3: rejection sampling over the
      # scalar field, seeded by LabeledExtract / LabeledExpand.
      def self.derive_keypair(ikm : Bytes) : {Bytes, Bytes}
        dkp_prk = HPKE.labeled_extract(kem_suite_id, Bytes.new(0), "dkp_prk", ikm)
        begin
          index = Bytes.new(1)
          counter = 0
          while counter < 256
            index[0] = counter.to_u8!
            candidate = HPKE.labeled_expand(kem_suite_id, dkp_prk, "candidate", index, NSK)
            begin
              # The private key is 32 big-endian bytes (the 0xFF bitmask of RFC
              # 9180 section 7.1.3 leaves it unchanged for P-256), so the range
              # check is the same one P-256 applies to every scalar.
              return {candidate, Age::P256.public_from_private(candidate)}
            rescue Error
              # Not a usable scalar: wipe it and try the next candidate.
              Secure.zeroize(candidate)
            end
            counter += 1
          end
          raise Error.new("HPKE P-256 DeriveKeyPair exhausted its candidates")
        ensure
          Secure.zeroize(dkp_prk)
        end
      end

      # SealBase (RFC 9180 section 6.1) for this ciphersuite.
      def self.seal(recipient : Bytes, info : Bytes, aad : Bytes, plaintext : Bytes,
                    pk_recipient : Bytes? = nil) : {Bytes, Bytes}
        shared_secret, enc = encap(recipient, nil, pk_recipient)
        begin
          {enc, HPKE.seal_once(suite_id, shared_secret, info, aad, plaintext)}
        ensure
          Secure.zeroize(shared_secret)
        end
      end

      # OpenBase (RFC 9180 section 6.1) for this ciphersuite.
      def self.open(enc : Bytes, private_key : Bytes, info : Bytes, aad : Bytes, ciphertext : Bytes,
                    pk_recipient : Bytes? = nil) : Bytes
        shared_secret = decap(enc, private_key, pk_recipient)
        begin
          HPKE.open_once(suite_id, shared_secret, info, aad, ciphertext)
        ensure
          Secure.zeroize(shared_secret)
        end
      end
    end

    # ==================== MLKEM768-X25519 (X-Wing) ====================

    # MLKEM768-X25519, draft-ietf-hpke-pq-03 section 4 with the concrete
    # construction of draft-connolly-cfrg-xwing-kem (also filippo.io/mlkem768/
    # xwing, which the age specification points at):
    #
    #   sk  = 32-byte seed
    #   (d || z, sk_X) = SHAKE256(sk, 96)
    #   pk  = ML-KEM-768.ek || X25519.pk                      (1216 bytes)
    #   ct  = ML-KEM-768.ct || X25519.pk_ephemeral            (1120 bytes)
    #   ss  = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
    #
    # Nsecret = 32, Nenc = 1120, Npk = 1216, Nsk = 32, and the KEM shares the
    # HPKE key schedule with HKDF-SHA256 and ChaCha20Poly1305.
    #
    # Error contract: every entry point raises only Age::Error on hostile
    # input (wrong sizes, an unreduced ML-KEM coefficient, a low-order X25519
    # point, an AEAD failure in open). Nothing else escapes. A forged or garbage
    # ML-KEM ciphertext is the one case that does NOT raise: FIPS 203 implicit
    # rejection returns a pseudorandom secret, and the HPKE AEAD in open then
    # fails with Age::Error.
    #
    # Low-order X25519 points: encap and decap reject an all-zero X25519 shared
    # secret (a low-order peer point) with Age::Error. The X-Wing draft
    # (draft-connolly-cfrg-xwing-kem) specifies no such check; it defines X25519
    # as a bare function and relies on the combiner. The Go implementation age
    # v1.4.0 uses does reject: filippo.io/hpke v0.4.0 pq.go calls
    # crypto/ecdh's PrivateKey.ECDH in encap (line 196) and decap (line 333),
    # and Go 1.27's crypto/ecdh/x25519.go (x25519Curve.ecdh, lines 82-89) returns
    # "bad X25519 remote ECDH input: low order point" when the result is all
    # zeros. So this shard matches Go and age; only an implementation that
    # follows the draft text literally would derive a secret from a low-order
    # point. Swallowing the check would also be a silent downgrade, because a
    # low-order point makes the X25519 half contribute nothing.
    module XWingSuite
      KEM_ID  = 0x647A
      KDF_ID  = 0x0001
      AEAD_ID = 0x0003

      NSECRET =   32
      NENC    = 1120
      NPK     = 1216
      NSK     =   32

      MLKEM_PUBLIC_KEY_SIZE = MLKEM768::PUBLIC_KEY_SIZE
      MLKEM_CIPHERTEXT_SIZE = MLKEM768::CIPHERTEXT_SIZE

      # The X-Wing domain separation string, the six bytes "\.//^\".
      XWING_LABEL = StaticArray[0x5C_u8, 0x2E_u8, 0x2F_u8, 0x2F_u8, 0x5E_u8, 0x5C_u8]

      def self.suite_id : Bytes
        HPKE.hpke_suite_id(KEM_ID, KDF_ID, AEAD_ID)
      end

      def self.kem_suite_id : Bytes
        HPKE.kem_suite_id(KEM_ID)
      end

      # An expanded X-Wing decapsulation key. Building one from the 32-byte seed
      # runs ML-KEM-768 key generation (matrix sampling and NTTs) exactly once,
      # so a caller that decapsulates many times keeps one of these instead of
      # paying that cost per call. It owns its secret buffers (copies, never the
      # caller's seed): call #wipe when done. #wipe is idempotent.
      class PrivateKey
        @decapsulation_key : Bytes
        @x25519_private : Bytes
        @x25519_public : Bytes
        @public_key : Bytes
        @wiped = false

        def initialize(seed : Bytes)
          unless seed.size == NSK
            raise Error.new("MLKEM768-X25519 seed must be #{NSK} bytes")
          end
          expanded = SHA3::SHAKE256.digest(seed, 96)
          mlkem_seed = expanded[0, 64].dup
          @x25519_private = expanded[64, 32].dup
          begin
            encapsulation_key, @decapsulation_key = MLKEM768.generate(mlkem_seed)
            @x25519_public = X25519.public_from_private(@x25519_private)
            @public_key = HPKE.concat(encapsulation_key, @x25519_public)
          ensure
            Secure.zeroize(expanded)
            Secure.zeroize(mlkem_seed)
          end
        end

        # The 1216-byte encapsulation key (a copy; the caller may keep or mutate it).
        def public_key : Bytes
          @public_key.dup
        end

        # Decap: the shared secret for a 1120-byte encapsulated key.
        #
        # Raises Age::Error when the key has been wiped, enc is not 1120 bytes,
        # or enc's X25519 half is a low-order point (all-zero shared secret,
        # deliberate, see the module note). A garbage ML-KEM half does not
        # raise (FIPS 203 implicit rejection): the result is a pseudorandom
        # secret that differs from the sender's.
        def decap(enc : Bytes) : Bytes
          raise Error.new("MLKEM768-X25519 private key has been wiped") if @wiped
          unless enc.size == NENC
            raise Error.new("MLKEM768-X25519 encapsulated key must be #{NENC} bytes")
          end

          ciphertext_mlkem = enc[0, MLKEM_CIPHERTEXT_SIZE]
          ciphertext_x25519 = enc[MLKEM_CIPHERTEXT_SIZE, 32]

          shared_mlkem = MLKEM768.decapsulate(@decapsulation_key, ciphertext_mlkem)
          begin
            shared_x25519 = X25519.shared_secret(@x25519_private, ciphertext_x25519)
            begin
              XWingSuite.combiner(shared_mlkem, shared_x25519, ciphertext_x25519, @x25519_public)
            ensure
              Secure.zeroize(shared_x25519)
            end
          ensure
            Secure.zeroize(shared_mlkem)
          end
        end

        # Overwrite the secret buffers. Safe to call more than once; #decap
        # raises Age::Error afterwards instead of deriving from zeroed material.
        def wipe : Nil
          @wiped = true
          Secure.zeroize(@decapsulation_key)
          Secure.zeroize(@x25519_private)
        end

        def inspect(io : IO) : Nil
          io << "#<" << self.class.name << " (secret hidden)>"
        end

        def to_s(io : IO) : Nil
          inspect(io)
        end
      end

      # DeriveKeyPair / PrivateKeyToPublicKey: the 1216-byte encapsulation key
      # for a 32-byte seed.
      #
      # Raises Age::Error if the seed is not exactly 32 bytes. Any 32-byte
      # seed is valid, so nothing else can fail.
      def self.public_key(seed : Bytes) : Bytes
        key = PrivateKey.new(seed)
        begin
          key.public_key
        ensure
          key.wipe
        end
      end

      # Encap: {shared secret, enc}. Both the X25519 ephemeral key and the
      # ML-KEM-768 message can be supplied for deterministic tests; the plain
      # two-argument form draws them from the CSPRNG.
      #
      # Raises Age::Error when: the recipient is not 1216 bytes; ephemeral_private
      # is given and is not 32 bytes; mlkem_message is given and is not 32 bytes;
      # the ML-KEM half of the recipient has an unreduced coefficient (FIPS 203
      # section 7.2 modulus check); or the recipient's X25519 half is a low-order
      # point, giving an all-zero shared secret (deliberate, see the module
      # note). A non-canonical X25519 u (high bit set, or >= p) is not an error:
      # the ladder reduces it, as RFC 7748 requires. No other exception escapes.
      def self.encap(
        recipient : Bytes,
        ephemeral_private : Bytes? = nil,
        mlkem_message : Bytes? = nil,
      ) : {Bytes, Bytes}
        unless recipient.size == NPK
          raise Error.new("MLKEM768-X25519 encapsulation key must be #{NPK} bytes")
        end

        # Check caller-supplied sizes before any work: X25519 would otherwise
        # raise IndexError on a short scalar.
        if ephemeral_private && ephemeral_private.size != 32
          raise Error.new("MLKEM768-X25519 ephemeral private key must be 32 bytes")
        end
        if mlkem_message && mlkem_message.size != MLKEM768::MESSAGE_SIZE
          raise Error.new("MLKEM768-X25519 ML-KEM message must be #{MLKEM768::MESSAGE_SIZE} bytes")
        end

        mlkem_public = recipient[0, MLKEM_PUBLIC_KEY_SIZE]
        x25519_public = recipient[MLKEM_PUBLIC_KEY_SIZE, 32]

        x25519_ephemeral = ephemeral_private || Random::Secure.random_bytes(32)
        begin
          ciphertext_x25519 = X25519.public_from_private(x25519_ephemeral)
          shared_x25519 = X25519.shared_secret(x25519_ephemeral, x25519_public)
          begin
            ciphertext_mlkem, shared_mlkem = if message = mlkem_message
                                               MLKEM768.encapsulate(mlkem_public, message)
                                             else
                                               MLKEM768.encapsulate(mlkem_public)
                                             end
            begin
              shared_secret = combiner(shared_mlkem, shared_x25519, ciphertext_x25519, x25519_public)
              {shared_secret, HPKE.concat(ciphertext_mlkem, ciphertext_x25519)}
            ensure
              Secure.zeroize(shared_mlkem)
            end
          ensure
            Secure.zeroize(shared_x25519)
          end
        ensure
          # Only wipe the ephemeral key when this call drew it: an explicitly
          # supplied one belongs to the caller.
          Secure.zeroize(x25519_ephemeral) if ephemeral_private.nil?
        end
      end

      # Decap: the shared secret for an encapsulated key and an expanded key.
      # See PrivateKey#decap for the error contract.
      def self.decap(enc : Bytes, key : PrivateKey) : Bytes
        key.decap(enc)
      end

      # Decap from a 32-byte seed: expands it, decapsulates, wipes. Prefer a
      # reused PrivateKey when decapsulating more than once.
      #
      # Raises Age::Error when the seed is not 32 bytes, enc is not 1120 bytes,
      # or enc's X25519 half is a low-order point (all-zero shared secret,
      # deliberate, see the module note). A random or forged ML-KEM half does
      # not raise: implicit rejection returns a pseudorandom 32-byte secret.
      def self.decap(enc : Bytes, seed : Bytes) : Bytes
        unless enc.size == NENC
          raise Error.new("MLKEM768-X25519 encapsulated key must be #{NENC} bytes")
        end
        key = PrivateKey.new(seed)
        begin
          key.decap(enc)
        ensure
          key.wipe
        end
      end

      # SealBase (RFC 9180 section 6.1) for this ciphersuite. Raises Age::Error
      # for every case encap does, and for a non-empty aad.
      def self.seal(recipient : Bytes, info : Bytes, aad : Bytes, plaintext : Bytes) : {Bytes, Bytes}
        shared_secret, enc = encap(recipient)
        begin
          {enc, HPKE.seal_once(suite_id, shared_secret, info, aad, plaintext)}
        ensure
          Secure.zeroize(shared_secret)
        end
      end

      # OpenBase (RFC 9180 section 6.1) for this ciphersuite. Raises Age::Error
      # for every case decap does; a garbage ML-KEM half passes decap by implicit
      # rejection and then fails here as an AEAD authentication Age::Error.
      def self.open(enc : Bytes, key : PrivateKey, info : Bytes, aad : Bytes, ciphertext : Bytes) : Bytes
        shared_secret = decap(enc, key)
        begin
          HPKE.open_once(suite_id, shared_secret, info, aad, ciphertext)
        ensure
          Secure.zeroize(shared_secret)
        end
      end

      def self.open(enc : Bytes, seed : Bytes, info : Bytes, aad : Bytes, ciphertext : Bytes) : Bytes
        shared_secret = decap(enc, seed)
        begin
          HPKE.open_once(suite_id, shared_secret, info, aad, ciphertext)
        ensure
          Secure.zeroize(shared_secret)
        end
      end

      # X-Wing combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
      protected def self.combiner(shared_mlkem : Bytes, shared_x25519 : Bytes, ciphertext_x25519 : Bytes, x25519_public : Bytes) : Bytes
        buffer = Bytes.new(shared_mlkem.size + shared_x25519.size + ciphertext_x25519.size + x25519_public.size + XWING_LABEL.size)
        offset = 0
        [shared_mlkem, shared_x25519, ciphertext_x25519, x25519_public].each do |part|
          part.copy_to(buffer + offset)
          offset += part.size
        end
        XWING_LABEL.to_slice.copy_to(buffer + offset)
        begin
          SHA3::SHA3256.digest(buffer)
        ensure
          Secure.zeroize(buffer)
        end
      end
    end

    # ==================== MLKEM768-P256 ====================

    # MLKEM768-P256, draft-ietf-hpke-pq-03 section 4, following filippo.io/hpke
    # v0.4.0 (the implementation age v1.4.0 uses for mlkem768p256tagv2):
    #
    #   sk  = 32-byte seed
    #   SHAKE256(sk) stream: d || z (64 bytes) for ML-KEM-768, then 32-byte
    #     P-256 scalar candidates, taking the first one in [1, n - 1]
    #   pk  = ML-KEM-768.ek || P-256 uncompressed point     (1184 + 65 = 1249)
    #   ct  = ML-KEM-768.ct || P-256 uncompressed ephemeral  (1088 + 65 = 1153)
    #   ss  = SHA3-256(ss_M || ss_T || ct_T || pk_T || "MLKEM768-P256")
    #
    # where ss_T is the 32-byte x coordinate of the P-256 ECDH product and
    # pk_T / ct_T are the 65-byte uncompressed encodings. There is no DHKEM
    # extract-and-expand step: the combiner output is the KEM shared secret.
    #
    # Error contract as for XWingSuite: only Age::Error escapes on hostile
    # input. A garbage ML-KEM half passes decap by implicit rejection and then
    # fails the HPKE AEAD in open.
    module MLKEM768P256Suite
      KEM_ID  = 0x0050
      KDF_ID  = 0x0001
      AEAD_ID = 0x0003

      NSECRET =   32
      NENC    = 1153
      NPK     = 1249
      NSK     =   32

      MLKEM_PUBLIC_KEY_SIZE = MLKEM768::PUBLIC_KEY_SIZE
      MLKEM_CIPHERTEXT_SIZE = MLKEM768::CIPHERTEXT_SIZE
      POINT_SIZE            = 65

      LABEL = "MLKEM768-P256"

      def self.suite_id : Bytes
        HPKE.hpke_suite_id(KEM_ID, KDF_ID, AEAD_ID)
      end

      # An expanded MLKEM768-P256 decapsulation key. Building one from the
      # 32-byte seed runs ML-KEM-768 key generation once; keep it for repeated
      # decapsulations. It owns its secret buffers: call #wipe when done.
      class PrivateKey
        @decapsulation_key : Bytes
        @p256_private : Bytes
        @p256_public : Bytes
        @public_key : Bytes
        @wiped = false

        def initialize(seed : Bytes)
          unless seed.size == NSK
            raise Error.new("MLKEM768-P256 seed must be #{NSK} bytes")
          end
          stream = SHA3::SHAKE256::Context.new
          begin
            stream.update(seed)
            mlkem_seed = stream.squeeze(MLKEM768::SEED_SIZE)
            scalar = Bytes.new(0)
            point = Bytes.new(0)
            # Unbounded, like filippo.io/hpke v0.4.0 pq.go (`for { s.Read(seedT);
            # NewPrivateKey ...}`): each candidate is out of range with
            # probability about 2^-32, so this ends almost immediately.
            loop do
              candidate = stream.squeeze(32)
              begin
                point = Age::P256.uncompressed_from_private(candidate)
                scalar = candidate
                break
              rescue Error
                # Out of range: the next 32 bytes of the stream are the next candidate.
                Secure.zeroize(candidate)
              end
            end
            @p256_private = scalar
            @p256_public = point
            begin
              encapsulation_key, @decapsulation_key = MLKEM768.generate(mlkem_seed)
              @public_key = HPKE.concat(encapsulation_key, @p256_public)
            ensure
              Secure.zeroize(mlkem_seed)
            end
          ensure
            stream.wipe
          end
        end

        # The 1249-byte encapsulation key (a copy).
        def public_key : Bytes
          @public_key.dup
        end

        # Decap: the shared secret for a 1153-byte encapsulated key. Raises
        # Age::Error when the key is wiped, enc has the wrong size, or enc's
        # P-256 half is not a valid curve point.
        def decap(enc : Bytes) : Bytes
          raise Error.new("MLKEM768-P256 private key has been wiped") if @wiped
          unless enc.size == NENC
            raise Error.new("MLKEM768-P256 encapsulated key must be #{NENC} bytes")
          end

          ciphertext_mlkem = enc[0, MLKEM_CIPHERTEXT_SIZE]
          ciphertext_p256 = enc[MLKEM_CIPHERTEXT_SIZE, POINT_SIZE]
          # Validates the point (SEC 1 uncompressed, on the curve).
          Age::P256.decompress(ciphertext_p256)

          shared_mlkem = MLKEM768.decapsulate(@decapsulation_key, ciphertext_mlkem)
          begin
            shared_p256 = Age::P256.shared_secret(@p256_private, ciphertext_p256)
            begin
              MLKEM768P256Suite.combiner(shared_mlkem, shared_p256, ciphertext_p256, @p256_public)
            ensure
              Secure.zeroize(shared_p256)
            end
          ensure
            Secure.zeroize(shared_mlkem)
          end
        end

        def wipe : Nil
          @wiped = true
          Secure.zeroize(@decapsulation_key)
          Secure.zeroize(@p256_private)
        end

        def inspect(io : IO) : Nil
          io << "#<" << self.class.name << " (secret hidden)>"
        end

        def to_s(io : IO) : Nil
          inspect(io)
        end
      end

      # The 1249-byte encapsulation key for a 32-byte seed.
      def self.public_key(seed : Bytes) : Bytes
        key = PrivateKey.new(seed)
        begin
          key.public_key
        ensure
          key.wipe
        end
      end

      # Validate a 1249-byte recipient encoding: the ML-KEM-768 modulus check
      # and the P-256 point check, as filippo.io/hpke's NewPublicKey does.
      # Raises Age::Error.
      def self.check_public_key(recipient : Bytes) : Nil
        unless recipient.size == NPK
          raise Error.new("MLKEM768-P256 encapsulation key must be #{NPK} bytes")
        end
        MLKEM768.check_encapsulation_key(recipient[0, MLKEM_PUBLIC_KEY_SIZE])
        unless recipient[MLKEM_PUBLIC_KEY_SIZE] == 0x04_u8
          raise Error.new("MLKEM768-P256 recipient P-256 point must be uncompressed")
        end
        Age::P256.decompress(recipient[MLKEM_PUBLIC_KEY_SIZE, POINT_SIZE])
      end

      # Encap: {shared secret, enc}. Raises Age::Error for a recipient that
      # check_public_key rejects.
      def self.encap(recipient : Bytes) : {Bytes, Bytes}
        check_public_key(recipient)
        mlkem_public = recipient[0, MLKEM_PUBLIC_KEY_SIZE]
        p256_public = recipient[MLKEM_PUBLIC_KEY_SIZE, POINT_SIZE]

        ephemeral_private, ciphertext_p256 = Age::P256.generate_keypair_uncompressed
        begin
          shared_p256 = Age::P256.shared_secret(ephemeral_private, p256_public)
          begin
            ciphertext_mlkem, shared_mlkem = MLKEM768.encapsulate(mlkem_public)
            begin
              shared_secret = combiner(shared_mlkem, shared_p256, ciphertext_p256, p256_public)
              {shared_secret, HPKE.concat(ciphertext_mlkem, ciphertext_p256)}
            ensure
              Secure.zeroize(shared_mlkem)
            end
          ensure
            Secure.zeroize(shared_p256)
          end
        ensure
          Secure.zeroize(ephemeral_private)
        end
      end

      def self.seal(recipient : Bytes, info : Bytes, aad : Bytes, plaintext : Bytes) : {Bytes, Bytes}
        shared_secret, enc = encap(recipient)
        begin
          {enc, HPKE.seal_once(suite_id, shared_secret, info, aad, plaintext)}
        ensure
          Secure.zeroize(shared_secret)
        end
      end

      def self.open(enc : Bytes, key : PrivateKey, info : Bytes, aad : Bytes, ciphertext : Bytes) : Bytes
        shared_secret = key.decap(enc)
        begin
          HPKE.open_once(suite_id, shared_secret, info, aad, ciphertext)
        ensure
          Secure.zeroize(shared_secret)
        end
      end

      # SHA3-256(ss_M || ss_T || ct_T || pk_T || "MLKEM768-P256").
      protected def self.combiner(shared_mlkem : Bytes, shared_p256 : Bytes, ciphertext_p256 : Bytes, p256_public : Bytes) : Bytes
        buffer = Bytes.new(shared_mlkem.size + shared_p256.size + ciphertext_p256.size + p256_public.size + LABEL.bytesize)
        offset = 0
        [shared_mlkem, shared_p256, ciphertext_p256, p256_public, LABEL.to_slice].each do |part|
          part.copy_to(buffer + offset)
          offset += part.size
        end
        begin
          SHA3::SHA3256.digest(buffer)
        ensure
          Secure.zeroize(buffer)
        end
      end
    end
  end
end
