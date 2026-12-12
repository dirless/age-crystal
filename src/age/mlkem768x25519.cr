# The age MLKEM768-X25519 (X-Wing) hybrid post-quantum recipient type
# (age v1.1.0, "The MLKEM768-X25519 (i.e. X-Wing) hybrid post-quantum recipient
# type" and "mlkem768x25519 recipient stanza").
#
# An identity is 32 bytes from the CSPRNG, encoded as Bech32 with HRP
# "AGE-SECRET-KEY-PQ-" and printed in upper case:
#
#   AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR
#
# The recipient is PrivateKeyToPublicKey(identity) as specified in
# filippo.io/hpke-pq for the MLKEM768-X25519 KEM, which is the X-Wing
# encapsulation key (draft-connolly-cfrg-xwing-kem section 5.2): 1216 bytes,
# ML-KEM-768 ek followed by an X25519 public key. It is encoded as Bech32 with
# HRP "age1pq":
#
#   age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5...
#
# A stanza wraps the file key with HPKE SealBase (RFC 9180 section 6.1) using
#
#   KEM  MLKEM768-X25519 (kem_id 0x647a)
#   KDF  HKDF-SHA256
#   AEAD ChaCha20Poly1305
#   pkR  recipient
#   info "age-encryption.org/mlkem768x25519"
#   aad  "" (empty)
#
# The result is two stanza arguments (the type name is the first):
#
#   -> mlkem768x25519 <base64 enc>
#   <base64 body>
#
# where enc is the 1120-byte HPKE encapsulated key from SealBase
# (1088-byte ML-KEM-768 ciphertext followed by the 32-byte X25519 ephemeral
# share) and the body is the 32-byte HPKE ciphertext (16-byte file key plus
# 16-byte tag).
#
# The identity implementation ignores stanzas of other types, rejects a
# mlkem768x25519 stanza that is structurally wrong (wrong argument count, an
# encapsulated key that is not canonical base64 of 1120 bytes, a body that is
# not 32 bytes) with Age::Error, and swallows a failing AEAD so a later stanza
# can still match, exactly as the X25519 identity does.

require "./bech32"
require "./chacha20poly1305"
require "./format"
require "./hpke"
require "./keys"
require "./mlkem"
require "./recipients"
require "./secure"
require "./x25519"

module Age
  MLKEM768X25519_STANZA_TYPE = "mlkem768x25519"

  # info for HPKE SealBase in the age specification:
  # info = "age-encryption.org/mlkem768x25519".
  MLKEM768X25519_INFO = "age-encryption.org/mlkem768x25519"

  # HRPs, without the separator that Bech32.encode appends itself.
  MLKEM768X25519_RECIPIENT_HRP = "age1pq"
  MLKEM768X25519_IDENTITY_HRP  = "age-secret-key-pq-"

  # X-Wing sizes (draft-connolly-cfrg-xwing-kem section 5.1).
  MLKEM768X25519_RECIPIENT_SIZE = 1216
  MLKEM768X25519_IDENTITY_SIZE  =   32
  MLKEM768X25519_ENC_SIZE       = 1120

  # Wraps the file key to an MLKEM768-X25519 recipient (age1pq1...).
  class MLKEM768X25519Recipient < Recipient
    getter public_key : PublicKey

    @encapsulation_key : Bytes

    def initialize(public_key : PublicKey | String)
      @public_key = public_key.is_a?(String) ? PublicKey.new(public_key) : public_key
      hrp, bytes = Bech32.decode(@public_key.value, nil)
      raise Error.new("Invalid recipient key HRP: #{hrp}") unless hrp == MLKEM768X25519_RECIPIENT_HRP
      unless bytes.size == MLKEM768X25519_RECIPIENT_SIZE
        raise Error.new("Invalid mlkem768x25519 recipient public key length")
      end
      @encapsulation_key = bytes
    end

    # MLKEM768-X25519 is the quantum-resistant option, and the age spec says a
    # file should not be addressable by both it and a classical recipient.
    def postquantum? : Bool
      true
    end

    def wrap(file_key : Bytes) : Format::Stanza
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      enc, body = HPKE::XWingSuite.seal(@encapsulation_key, MLKEM768X25519_INFO.to_slice, Bytes.new(0), file_key)
      Format::Stanza.new(MLKEM768X25519_STANZA_TYPE, [Format.b64_encode(enc)], body)
    end
  end

  # The matching identity: AGE-SECRET-KEY-PQ-1... over the 32-byte X-Wing seed.
  class MLKEM768X25519Identity < Identity
    # Expanding the seed runs a whole ML-KEM-768 key generation, so it is done
    # lazily, once, and shared by every unwrap and by #public_key. An identity
    # that is only constructed (for example to be parsed and discarded) pays
    # nothing.
    getter public_key : PublicKey do
      PublicKey.new(Bech32.encode(MLKEM768X25519_RECIPIENT_HRP, expanded_key.public_key))
    end

    @seed : Bytes
    @expanded_key : HPKE::XWingSuite::PrivateKey?

    def initialize(identity : String)
      hrp, bytes = Bech32.decode(identity, nil)
      raise Error.new("Invalid identity key HRP: #{hrp}") unless hrp == MLKEM768X25519_IDENTITY_HRP
      unless bytes.size == MLKEM768X25519_IDENTITY_SIZE
        raise Error.new("Invalid identity key length")
      end
      @seed = bytes
    end

    def no_match_message : String
      "No matching mlkem768x25519 recipient found"
    end

    def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
      stanzas.each do |stanza|
        next unless stanza.type == MLKEM768X25519_STANZA_TYPE

        # The age specification gives mlkem768x25519 two arguments, the first
        # being the type name, so the parsed argument list after the type holds
        # one.
        raise Error.new("mlkem768x25519 stanza must have two arguments") unless stanza.args.size == 1

        enc = canonical_b64(stanza.args[0], "mlkem768x25519 stanza encapsulated key")
        unless enc.size == MLKEM768X25519_ENC_SIZE
          raise Error.new("mlkem768x25519 stanza encapsulated key must be #{MLKEM768X25519_ENC_SIZE} bytes")
        end
        unless stanza.body.size == FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE
          raise Error.new("mlkem768x25519 stanza body must be #{FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE} bytes")
        end

        begin
          return HPKE::XWingSuite.open(enc, expanded_key, MLKEM768X25519_INFO.to_slice, Bytes.new(0), stanza.body)
        rescue Error
          # Wrong recipient, or a ciphertext this key cannot decapsulate: a
          # later stanza may still be ours.
          next
        end
      end
      nil
    end

    private def expanded_key : HPKE::XWingSuite::PrivateKey
      @expanded_key ||= HPKE::XWingSuite::PrivateKey.new(@seed)
    end

    # The age specification requires canonical (unpadded) base64 in stanza
    # arguments. Format.b64_decode is more permissive, so re-encode to check.
    private def canonical_b64(value : String, label : String) : Bytes
      bytes = Format.b64_decode(value)
      raise Error.new("#{label} is not canonical base64") unless Format.b64_encode(bytes) == value
      bytes
    end
  end
end
