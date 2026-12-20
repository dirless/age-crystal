# The age hybrid post-quantum tagged recipient type as age v1.4.0 writes it:
# mlkem768p256tagv2 for age1tagpq1... recipients (C2SP/C2SP#402).
#
# The recipient is the 1249-byte concatenation of the ML-KEM-768 encapsulation
# key (1184 bytes) and the P-256 public key in 65-byte uncompressed form,
# Bech32 with HRP "age1tagpq" (about 2000 characters, so no 90 character cap).
# A stanza wraps the file key with HPKE SealBase using
#
#   KEM  MLKEM768-P256 (kem_id 0x0050, draft-ietf-hpke-pq-03, see
#        HPKE::MLKEM768P256Suite for the combiner)
#   KDF  HKDF-SHA256
#   AEAD ChaCha20Poly1305
#   pkR  recipient
#   info "age-encryption.org/mlkem768p256tagv2"
#   aad  "" (empty)
#
#   -> mlkem768p256tagv2 <base64 tag> <base64 enc>
#   <base64 body>
#
# with the 1153-byte enc (1088-byte ML-KEM ciphertext, 65-byte P-256 ephemeral
# point), a 32-byte body, and the 4-byte tag
#
#   tag = HKDF-Extract-SHA-256(ikm = enc || SHA-256(recipient),
#                              salt = "age-encryption.org/mlkem768p256tagv2")[0, 4]
#
# over the whole 1249-byte recipient. The legacy mlkem768p256tag stanza differs
# only in the label ("age-encryption.org/mlkem768p256tag") and in a tag over
# SHA-256(recipient[1184:])[0, 4], the P-256 part only; the identity accepts it
# (the specification says identities SHOULD) and the recipient never writes it.
#
# The age specification defines no identity encoding for the tagged types
# (identities live in plugins), so the identity here is this shard's own
# convention and is NOT portable: Bech32 HRP "age-secret-key-tagpq-", printed
# upper case as AGE-SECRET-KEY-TAGPQ-1..., over a 32-byte seed. The seed expands
# exactly as filippo.io/hpke's MLKEM768-P256 NewPrivateKey does (see
# HPKE::MLKEM768P256Suite::PrivateKey), so a seed handed to that Go function
# yields the same key pair, but no tool other than this shard reads this string.
#
# Post-quantum recipients cannot be mixed with classical ones, so
# #postquantum? is true and Age.encrypt refuses a mixed list.

require "./bech32"
require "./constant_time"
require "./format"
require "./hpke"
require "./keys"
require "./p256tagv2"
require "./plugin"
require "./recipients"
require "./secure"
require "./sha256"

module Age
  MLKEM768P256TAGV2_STANZA_TYPE = "mlkem768p256tagv2"
  MLKEM768P256TAGV2_INFO        = "age-encryption.org/mlkem768p256tagv2"

  # The legacy stanza, accepted by the identity only.
  MLKEM768P256TAG_STANZA_TYPE = "mlkem768p256tag"
  MLKEM768P256TAG_INFO        = "age-encryption.org/mlkem768p256tag"

  MLKEM768P256TAGV2_RECIPIENT_HRP    = "age1tagpq"
  MLKEM768P256TAGV2_IDENTITY_HRP     = "age-secret-key-tagpq-"
  MLKEM768P256TAGV2_RECIPIENT_PREFIX = "age1tagpq1"
  MLKEM768P256TAGV2_IDENTITY_PREFIX  = "AGE-SECRET-KEY-TAGPQ-1"

  MLKEM768P256TAGV2_RECIPIENT_SIZE = HPKE::MLKEM768P256Suite::NPK
  MLKEM768P256TAGV2_IDENTITY_SIZE  = HPKE::MLKEM768P256Suite::NSK
  MLKEM768P256TAGV2_ENC_SIZE       = HPKE::MLKEM768P256Suite::NENC

  # Exact Bech32 lengths for those fixed payloads, passed as the decoder's
  # maximum so an overlength key is refused before any decoding work.
  MLKEM768P256TAGV2_RECIPIENT_MAX_LENGTH = Bech32.encoded_length(
    MLKEM768P256TAGV2_RECIPIENT_HRP, MLKEM768P256TAGV2_RECIPIENT_SIZE)
  MLKEM768P256TAGV2_IDENTITY_MAX_LENGTH = Bech32.encoded_length(
    MLKEM768P256TAGV2_IDENTITY_HRP, MLKEM768P256TAGV2_IDENTITY_SIZE)

  # Wraps the file key to an MLKEM768-P256 recipient (age1tagpq1...).
  class MLKEM768P256TagV2Recipient < Recipient
    getter public_key : PublicKey

    @encapsulation_key : Bytes
    @recipient_hash : Bytes

    def initialize(public_key : PublicKey | String)
      @public_key = public_key.is_a?(String) ? PublicKey.new(public_key) : public_key
      unless @public_key.value.starts_with?(MLKEM768P256TAGV2_RECIPIENT_PREFIX)
        raise Error.new("Invalid recipient key format: must start with '#{MLKEM768P256TAGV2_RECIPIENT_PREFIX}'")
      end
      hrp, bytes = Bech32.decode(@public_key.value, MLKEM768P256TAGV2_RECIPIENT_MAX_LENGTH)
      unless hrp == MLKEM768P256TAGV2_RECIPIENT_HRP
        raise Error.new("Invalid recipient key HRP: #{Plugin::MessageText.fragment(hrp)}")
      end
      unless bytes.size == MLKEM768P256TAGV2_RECIPIENT_SIZE
        raise Error.new("Invalid mlkem768p256tagv2 recipient public key length")
      end
      # Reject a bad ML-KEM key or P-256 point at construction.
      HPKE::MLKEM768P256Suite.check_public_key(bytes)
      @encapsulation_key = bytes
      @recipient_hash = SHA256.digest(bytes).dup
    end

    def postquantum? : Bool
      true
    end

    def wrap(file_key : Bytes) : Format::Stanza
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      enc, body = HPKE::MLKEM768P256Suite.seal(
        @encapsulation_key, MLKEM768P256TAGV2_INFO.to_slice, Bytes.new(0), file_key)
      tag = TagV2.tag(MLKEM768P256TAGV2_INFO, enc, @recipient_hash)
      Format::Stanza.new(
        MLKEM768P256TAGV2_STANZA_TYPE,
        [Format.b64_encode(tag), Format.b64_encode(enc)],
        body,
      )
    end
  end

  # The matching identity: AGE-SECRET-KEY-TAGPQ-1... over a 32-byte seed
  # (shard-only convention), accepting mlkem768p256tagv2 and legacy
  # mlkem768p256tag stanzas.
  class MLKEM768P256TagV2Identity < Identity
    # Expanding the seed runs a whole ML-KEM-768 key generation, so it is done
    # lazily and once.
    getter public_key : PublicKey do
      PublicKey.new(Bech32.encode(MLKEM768P256TAGV2_RECIPIENT_HRP, expanded_key.public_key))
    end

    @seed : Bytes
    @expanded_key : HPKE::MLKEM768P256Suite::PrivateKey?
    @hash_v2 : Bytes?
    @hash_v1 : Bytes?

    def initialize(identity : String)
      unless identity.starts_with?(MLKEM768P256TAGV2_IDENTITY_PREFIX)
        raise Error.new("Invalid identity key format: must start with '#{MLKEM768P256TAGV2_IDENTITY_PREFIX}'")
      end
      hrp, bytes = Bech32.decode(identity, MLKEM768P256TAGV2_IDENTITY_MAX_LENGTH)
      unless hrp == MLKEM768P256TAGV2_IDENTITY_HRP
        raise Error.new("Invalid identity key HRP: #{Plugin::MessageText.fragment(hrp)}")
      end
      raise Error.new("Invalid identity key length") unless bytes.size == MLKEM768P256TAGV2_IDENTITY_SIZE
      @seed = bytes
    end

    def no_match_message : String
      "No matching mlkem768p256tagv2 recipient found"
    end

    def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
      stanzas.each do |stanza|
        legacy = false
        case stanza.type
        when MLKEM768P256TAGV2_STANZA_TYPE then nil
        when MLKEM768P256TAG_STANZA_TYPE   then legacy = true
        else
          next
        end

        tag, enc = TagV2.parse(stanza, MLKEM768P256TAGV2_ENC_SIZE)

        info = legacy ? MLKEM768P256TAG_INFO : MLKEM768P256TAGV2_INFO
        expected = TagV2.tag(info, enc, legacy ? recipient_hash_v1 : recipient_hash_v2)
        next unless ConstantTime.eq(tag, expected)

        # Decapsulation failing (invalid P-256 half, or a wiped key) is a hard
        # error; only an AEAD failure skips.
        shared_secret = expanded_key.decap(enc)
        begin
          return HPKE.open_once(HPKE::MLKEM768P256Suite.suite_id, shared_secret, info.to_slice, Bytes.new(0), stanza.body)
        rescue Error
          next
        ensure
          Secure.zeroize(shared_secret)
        end
      end
      nil
    end

    private def expanded_key : HPKE::MLKEM768P256Suite::PrivateKey
      @expanded_key ||= HPKE::MLKEM768P256Suite::PrivateKey.new(@seed)
    end

    private def recipient_hash_v2 : Bytes
      @hash_v2 ||= SHA256.digest(expanded_key.public_key).dup
    end

    # Legacy: the first 4 bytes of SHA-256 over the P-256 part (recipient[1184:]).
    private def recipient_hash_v1 : Bytes
      @hash_v1 ||= SHA256.digest(expanded_key.public_key[HPKE::MLKEM768P256Suite::MLKEM_PUBLIC_KEY_SIZE..])[0, P256TAG_TAG_SIZE].dup
    end
  end
end
