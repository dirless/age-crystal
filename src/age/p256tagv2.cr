# The age "tagged recipient types" as age v1.4.0 writes them: p256tagv2 for
# age1tag1... recipients (C2SP/C2SP#402, "p256tagv2 recipient stanza", and the
# "Legacy p256tag and mlkem768p256tag recipient stanzas" section).
#
# The recipient encoding is unchanged from v1: a P-256 public key in 33-byte
# SEC 1 compressed form, Bech32 with HRP "age1tag". A stanza wraps the file key
# with HPKE SealBase (RFC 9180 section 6.1) using
#
#   KEM  DHKEM(P-256, HKDF-SHA256)
#   KDF  HKDF-SHA256
#   AEAD ChaCha20Poly1305
#   pkR  decompress(recipient), the uncompressed P-256 point
#   info "age-encryption.org/p256tagv2"
#   aad  "" (empty)
#
# and is written as three stanza arguments (the type name is the first):
#
#   -> p256tagv2 <base64 tag> <base64 enc>
#   <base64 body>
#
# with the 65-byte HPKE encapsulated key enc, a 32-byte body, and the 4-byte tag
#
#   tag = HKDF-Extract-SHA-256(ikm = enc || SHA-256(recipient),
#                              salt = "age-encryption.org/p256tagv2")[0, 4]
#
# where recipient is the 33-byte compressed encoding. Unlike v1, the whole
# 32-byte hash goes into the tag, so the tag can no longer be brute-forced to
# link files to a recipient the observer does not know.
#
# P256TagV2Identity reuses this shard's own v1 identity convention
# (AGE-SECRET-KEY-TAG-1..., the 32-byte P-256 scalar; the age spec defines no
# identity encoding for tagged types, so it is not portable) and accepts both
# the p256tagv2 stanza and the legacy v1 p256tag stanza for the same key, as the
# specification says identities SHOULD. Writers MUST NOT produce the legacy
# stanza, so P256TagV2Recipient only writes p256tagv2. The v1 classes in
# p256tag.cr are untouched.
#
# Identity stanza handling follows the specification: other stanza types are
# ignored; a stanza with the wrong argument count, a tag that is not canonical
# base64 of 4 bytes, an enc that is not canonical base64 of 65 bytes, or a body
# that is not exactly 32 bytes raises Age::Error; a tag mismatch is a quiet skip
# before any KEM work; a tag match with a failing AEAD is skipped too.

require "./p256tag"

module Age
  P256TAGV2_STANZA_TYPE = "p256tagv2"
  P256TAGV2_INFO        = "age-encryption.org/p256tagv2"

  # Shared by the two v2 tagged types: stanza shape validation and the tag.
  module TagV2
    TAG_SIZE  =  4
    BODY_SIZE = 32

    # Validate a tagged stanza with exactly `<type> <tag> <enc>` and a 32-byte
    # body, returning {tag, enc}. Raises Age::Error on any structural problem.
    def self.parse(stanza : Format::Stanza, enc_size : Int32) : {Bytes, Bytes}
      type = stanza.type
      unless stanza.args.size == 2
        raise Error.new("#{type} stanza must have three arguments")
      end
      tag = Format.b64_decode(stanza.args[0])
      raise Error.new("#{type} stanza tag must be #{TAG_SIZE} bytes") unless tag.size == TAG_SIZE
      enc = Format.b64_decode(stanza.args[1])
      raise Error.new("#{type} stanza encapsulated key must be #{enc_size} bytes") unless enc.size == enc_size
      unless stanza.body.size == BODY_SIZE
        raise Error.new("#{type} stanza body must be #{BODY_SIZE} bytes")
      end
      {tag, enc}
    end

    # HKDF-Extract-SHA-256(ikm = enc || recipient_hash, salt = label)[0, 4].
    def self.tag(label : String, enc : Bytes, recipient_hash : Bytes) : Bytes
      HPKE.extract(label.to_slice, HPKE.concat(enc, recipient_hash))[0, TAG_SIZE].dup
    end
  end

  # Wraps the file key to a P-256 hardware key (age1tag1...) as p256tagv2.
  class P256TagV2Recipient < Recipient
    getter public_key : PublicKey

    @compressed : Bytes
    @uncompressed : Bytes
    @recipient_hash : Bytes

    def initialize(public_key : PublicKey | String)
      @public_key = public_key.is_a?(String) ? PublicKey.new(public_key) : public_key
      hrp, bytes = Bech32.decode(@public_key.value)
      raise Error.new("Invalid recipient key HRP: #{hrp}") unless hrp == P256TAG_RECIPIENT_HRP
      unless bytes.size == P256TAG_RECIPIENT_SIZE
        raise Error.new("Invalid p256tagv2 recipient public key length")
      end
      @uncompressed = Age::P256.decompress(bytes)
      @compressed = bytes
      @recipient_hash = SHA256.digest(bytes).dup
    end

    def wrap(file_key : Bytes) : Format::Stanza
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      enc, body = HPKE::P256Suite.seal(
        @compressed, P256TAGV2_INFO.to_slice, Bytes.new(0), file_key, @uncompressed)
      tag = TagV2.tag(P256TAGV2_INFO, enc, @recipient_hash)
      Format::Stanza.new(
        P256TAGV2_STANZA_TYPE,
        [Format.b64_encode(tag), Format.b64_encode(enc)],
        body,
      )
    end
  end

  # The matching identity: AGE-SECRET-KEY-TAG-1... over a 32-byte P-256 scalar,
  # accepting p256tagv2 and legacy p256tag stanzas.
  class P256TagV2Identity < Identity
    getter public_key : PublicKey

    @private_key : Bytes
    @uncompressed : Bytes
    @hash_v2 : Bytes
    @hash_v1 : Bytes

    def initialize(identity : String)
      unless identity.starts_with?(P256TAG_IDENTITY_PREFIX)
        raise Error.new("Invalid identity key format: must start with '#{P256TAG_IDENTITY_PREFIX}'")
      end
      hrp, bytes = Bech32.decode(identity)
      raise Error.new("Invalid identity key HRP: #{hrp}") unless hrp == P256TAG_IDENTITY_HRP
      raise Error.new("Invalid identity key length") unless bytes.size == 32
      @private_key = bytes
      compressed = Age::P256.public_from_private(@private_key)
      @uncompressed = Age::P256.decompress(compressed)
      digest = SHA256.digest(compressed)
      @hash_v2 = digest.dup
      @hash_v1 = digest[0, P256TAG_TAG_SIZE].dup
      @public_key = PublicKey.new(Bech32.encode(P256TAG_RECIPIENT_HRP, compressed))
    end

    def no_match_message : String
      "No matching p256tagv2 recipient found"
    end

    def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
      stanzas.each do |stanza|
        info, recipient_hash = case stanza.type
                               when P256TAGV2_STANZA_TYPE then {P256TAGV2_INFO, @hash_v2}
                               when P256TAG_STANZA_TYPE   then {P256TAG_INFO, @hash_v1}
                               else
                                 next
                               end

        tag, enc = TagV2.parse(stanza, P256TAG_ENC_SIZE)

        # A stanza addressed to somebody else has a different tag: skip it
        # without any KEM work.
        next unless ConstantTime.eq(tag, TagV2.tag(info, enc, recipient_hash))

        # Decapsulation failing is a hard error; only an AEAD failure skips.
        shared_secret = HPKE::P256Suite.decap(enc, @private_key, @uncompressed)
        begin
          return HPKE.open_once(HPKE::P256Suite.suite_id, shared_secret, info.to_slice, Bytes.new(0), stanza.body)
        rescue Error
          next
        ensure
          Secure.zeroize(shared_secret)
        end
      end
      nil
    end
  end
end
