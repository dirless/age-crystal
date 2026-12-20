# The age "tagged recipient type" p256tag (age v1.1.0, "The tagged recipient
# types" and "p256tag recipient stanza").
#
# The recipient is a P-256 public key in 33-byte SEC 1 compressed form, encoded
# as Bech32 with HRP "age1tag":
#
#   age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e
#
# A stanza wraps the file key with HPKE SealBase (RFC 9180 section 6.1) using
#
#   KEM  DHKEM(P-256, HKDF-SHA256)
#   KDF  HKDF-SHA256
#   AEAD ChaCha20Poly1305
#   pkR  decompress(recipient), the uncompressed P-256 point
#   info "age-encryption.org/p256tag"
#   aad  "" (empty)
#
# and is written as three stanza arguments (the type name is the first):
#
#   -> p256tag <base64 tag> <base64 enc>
#   <base64 body>
#
# where enc is the 65-byte HPKE encapsulated key (uncompressed) and the body is
# the 32-byte HPKE ciphertext (16-byte file key plus 16-byte tag). The 4-byte
# tag is
#
#   tag = HKDF-Extract-SHA-256(ikm = enc || SHA-256(recipient)[0, 4],
#                              salt = "age-encryption.org/p256tag")[0, 4]
#
# with the SHA-256 taken over the *compressed* point encoding, so a hardware
# key that stores only that truncated hash can recognise its own stanzas before
# asking for user presence.
#
# The age specification only defines the recipient encoding for this type
# ("We expect these recipients to be used as the public side of hardware
# specific plugin identities"), so the identity string here is this shard's
# choice, mirroring the native key convention: Bech32 with HRP
# "age-secret-key-tag-" over the 32-byte P-256 scalar, printed in upper case as
# AGE-SECRET-KEY-TAG-1....
#
# The identity implementation ignores stanzas of other types, rejects a p256tag
# stanza that is structurally wrong (wrong argument count, a tag that is not 4
# bytes, an encapsulated key that is not 65 bytes, a body that is not 32 bytes)
# with Age::Error, and quietly skips a stanza whose tag does not match its own
# recipient, which is the whole point of the tagged types. A tag match with a
# failing AEAD means the stanza is not decryptable with this key, so it is
# skipped the same way the X25519 identity treats an AEAD failure; a tampered
# header is still caught by the header MAC.

require "./bech32"
require "./chacha20poly1305"
require "./constant_time"
require "./format"
require "./hpke"
require "./keys"
require "./p256"
require "./recipients"
require "./secure"
require "./sha256"

module Age
  P256TAG_STANZA_TYPE = "p256tag"

  # info for HPKE SealBase, and the HKDF-Extract salt for the stanza tag. The
  # age specification uses the same string for both:
  # info = "age-encryption.org/p256tag", and
  # salt = "age-encryption.org/p256tag" when deriving the tag.
  P256TAG_INFO = "age-encryption.org/p256tag"

  # HRPs, without the separator that Bech32.encode appends itself.
  P256TAG_RECIPIENT_HRP   = "age1tag"
  P256TAG_IDENTITY_HRP    = "age-secret-key-tag-"
  P256TAG_IDENTITY_PREFIX = "AGE-SECRET-KEY-TAG-1"

  # Length of the truncated recipient hash the tag commits to.
  P256TAG_TAG_SIZE = 4

  # The recipient is a compressed P-256 point; the HPKE encapsulated key is an
  # uncompressed one.
  P256TAG_RECIPIENT_SIZE = 33
  P256TAG_ENC_SIZE       = 65
  P256TAG_IKM_SIZE       = 69

  # Wraps the file key to a P-256 hardware key (age1tag1...).
  class P256TagRecipient < Recipient
    getter public_key : PublicKey

    # 33-byte compressed point, which is what the tag hashes, and its 65-byte
    # uncompressed form, which HPKE needs.
    @compressed : Bytes
    @uncompressed : Bytes
    @recipient_hash : Bytes

    def initialize(public_key : PublicKey | String)
      @public_key = public_key.is_a?(String) ? PublicKey.new(public_key) : public_key
      hrp, bytes = Bech32.decode(@public_key.value)
      raise Error.new("Invalid recipient key HRP: #{hrp}") unless hrp == P256TAG_RECIPIENT_HRP
      unless bytes.size == P256TAG_RECIPIENT_SIZE
        raise Error.new("Invalid p256tag recipient public key length")
      end
      # Validate the point now, so a malformed recipient string fails at
      # construction instead of at the first wrap, and keep the uncompressed
      # encoding so seal does not decompress it again.
      @uncompressed = Age::P256.decompress(bytes)
      @compressed = bytes
      @recipient_hash = SHA256.digest(bytes)[0, P256TAG_TAG_SIZE].dup
    end

    def wrap(file_key : Bytes) : Format::Stanza
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      enc, body = HPKE::P256Suite.seal(
        @compressed, P256TAG_INFO.to_slice, Bytes.new(0), file_key, @uncompressed)
      tag = P256TagRecipient.tag_from_hash(enc, @recipient_hash)
      Format::Stanza.new(
        P256TAG_STANZA_TYPE,
        [Format.b64_encode(tag), Format.b64_encode(enc)],
        body,
      )
    end

    # tag = HKDF-Extract-SHA-256(ikm = enc || SHA-256(recipient)[0, 4],
    #                            salt = "age-encryption.org/p256tag")[0, 4]
    def self.tag(enc : Bytes, compressed_recipient : Bytes) : Bytes
      tag_from_hash(enc, SHA256.digest(compressed_recipient)[0, P256TAG_TAG_SIZE])
    end

    # The tag from an already-hashed recipient, using a stack buffer for the
    # ikm so the per-stanza path allocates nothing.
    def self.tag_from_hash(enc : Bytes, recipient_hash : Bytes) : Bytes
      size = enc.size + recipient_hash.size
      raise Error.new("p256tag tag input is too long") if size > P256TAG_IKM_SIZE
      buffer = uninitialized StaticArray(UInt8, P256TAG_IKM_SIZE)
      ikm = buffer.to_slice[0, size]
      enc.copy_to(ikm)
      recipient_hash.copy_to(ikm + enc.size)
      begin
        HPKE.extract(P256TAG_INFO.to_slice, ikm)[0, P256TAG_TAG_SIZE]
      ensure
        Secure.zeroize(ikm)
      end
    end
  end

  # The matching identity: AGE-SECRET-KEY-TAG-1... over a 32-byte P-256 scalar.
  class P256TagIdentity < Identity
    getter public_key : PublicKey

    @private_key : Bytes
    @compressed : Bytes
    @uncompressed : Bytes
    @recipient_hash : Bytes

    def initialize(identity : String)
      unless identity.starts_with?(P256TAG_IDENTITY_PREFIX)
        raise Error.new("Invalid identity key format: must start with '#{P256TAG_IDENTITY_PREFIX}'")
      end
      hrp, bytes = Bech32.decode(identity)
      raise Error.new("Invalid identity key HRP: #{hrp}") unless hrp == P256TAG_IDENTITY_HRP
      raise Error.new("Invalid identity key length") unless bytes.size == 32
      @private_key = bytes
      @compressed = Age::P256.public_from_private(@private_key)
      @uncompressed = Age::P256.decompress(@compressed)
      @recipient_hash = SHA256.digest(@compressed)[0, P256TAG_TAG_SIZE].dup
      @public_key = PublicKey.new(Bech32.encode(P256TAG_RECIPIENT_HRP, @compressed))
    end

    def no_match_message : String
      "No matching p256tag recipient found"
    end

    def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
      stanzas.each do |stanza|
        next unless stanza.type == P256TAG_STANZA_TYPE

        # The age specification gives p256tag three arguments, the first being
        # the type name, so the parsed argument list after the type holds two.
        raise Error.new("p256tag stanza must have three arguments") unless stanza.args.size == 2

        tag = Format.b64_decode(stanza.args[0])
        raise Error.new("p256tag stanza tag must be #{P256TAG_TAG_SIZE} bytes") unless tag.size == P256TAG_TAG_SIZE
        enc = Format.b64_decode(stanza.args[1])
        raise Error.new("p256tag stanza encapsulated key must be #{P256TAG_ENC_SIZE} bytes") unless enc.size == P256TAG_ENC_SIZE
        unless stanza.body.size == FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE
          raise Error.new("p256tag stanza body must be #{FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE} bytes")
        end

        # A stanza addressed to somebody else has a different tag: skip it
        # without ever touching the AEAD.
        next unless ConstantTime.eq(tag, P256TagRecipient.tag_from_hash(enc, @recipient_hash))

        # Decapsulation failing (an invalid encapsulated key) is a hard error,
        # as in age's reference identity; only an AEAD failure is a skip.
        shared_secret = HPKE::P256Suite.decap(enc, @private_key, @uncompressed)
        begin
          return HPKE.open_once(HPKE::P256Suite.suite_id, shared_secret, P256TAG_INFO.to_slice, Bytes.new(0), stanza.body)
        rescue Error
          # The tag matched but the AEAD did not: this key cannot decrypt this
          # stanza, so a later stanza may still be ours.
          next
        ensure
          Secure.zeroize(shared_secret)
        end
      end
      nil
    end
  end
end
