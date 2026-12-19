# Recipients and identities: the two directions of age header key wrapping.
#
# A `Recipient` turns a file key into one header stanza. An `Identity` reads the
# stanzas of an existing header and returns the file key, or nil when none of
# them is addressed to it. X25519 and passphrase (scrypt) wrapping live here,
# together with a raw stanza passthrough for stanza types this shard does not
# implement itself.

require "./bech32"
require "./chacha20poly1305"
require "./format"
require "./hkdf"
require "./keys"
require "./scrypt"
require "./secure"
require "./x25519"

module Age
  X25519_STANZA_TYPE = "X25519"
  SCRYPT_STANZA_TYPE = "scrypt"

  # Every wrap key protects exactly one file key, so the all-zero nonce is both
  # safe and what the age spec fixes for these stanza types.
  ZERO_WRAP_NONCE = StaticArray(UInt8, ChaCha20Poly1305::NONCE_SIZE).new(0_u8)

  # X25519 wrap key: HKDF-SHA256 over the ECDH secret, salted with the ephemeral
  # public key followed by the recipient's. Shared by the wrapping and the
  # unwrapping side so the two cannot drift apart.
  module X25519Wrap
    def self.key(private_key : Bytes, peer_public : Bytes, ephemeral_public : Bytes, recipient_public : Bytes) : Bytes
      salt = Bytes.new(ephemeral_public.size + recipient_public.size)
      ephemeral_public.copy_to(salt)
      recipient_public.copy_to(salt + ephemeral_public.size)
      shared = X25519.shared_secret(private_key, peer_public)
      begin
        HKDF.sha256(shared, salt, X25519_INFO.to_slice, ChaCha20Poly1305::KEY_SIZE)
      ensure
        Secure.zeroize(shared)
      end
    end
  end

  # Something that can wrap a file key into a header stanza.
  abstract class Recipient
    abstract def wrap(file_key : Bytes) : Format::Stanza

    # Every stanza this recipient needs in the header, in order.
    #
    # The built-in types need exactly one, so the default forwards to `#wrap`.
    # An age plugin may legitimately need several stanzas for one file key, so
    # `Age.encrypt` writes all of them; a plugin recipient overrides this and
    # can leave `#wrap` raising when more than one stanza comes back.
    def wrap_all(file_key : Bytes) : Array(Format::Stanza)
      [wrap(file_key)]
    end

    # True for passphrase recipients. The age spec allows an scrypt stanza only
    # as the sole stanza of a header, so whoever writes the header has to ask.
    def scrypt? : Bool
      false
    end

    # True for recipients that stay secure against quantum computers. The age
    # spec says a file SHOULD NOT be encrypted to both a post-quantum and a
    # classical recipient, because that downgrades the file to the classical
    # one, so `Age.encrypt` refuses the mix. Upstream Go age enforces the same
    # rule through its "postquantum" recipient label.
    def postquantum? : Bool
      false
    end
  end

  # Wraps the file key to a native age public key (age1...).
  class X25519Recipient < Recipient
    getter public_key : PublicKey

    @public_key_bytes : Bytes

    def initialize(@public_key : PublicKey)
      hrp, bytes = Bech32.decode(@public_key.value)
      raise Error.new("Invalid recipient key HRP: #{hrp}") unless hrp == "age"
      raise Error.new("Invalid recipient public key length") unless bytes.size == 32
      @public_key_bytes = bytes
    end

    def wrap(file_key : Bytes) : Format::Stanza
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      ephemeral_private, ephemeral_public = X25519.generate_keypair
      begin
        wrap_key = X25519Wrap.key(ephemeral_private, @public_key_bytes, ephemeral_public, @public_key_bytes)
        body = ChaCha20Poly1305.encrypt(wrap_key, ZERO_WRAP_NONCE.to_slice, file_key)
        Format::Stanza.new(X25519_STANZA_TYPE, [Format.b64_encode(ephemeral_public)], body)
      ensure
        Secure.zeroize(wrap_key, ephemeral_private)
      end
    end
  end

  # Passphrase recipient, the scrypt stanza. Its stanza has to be the only one
  # in the header, which is what `#scrypt?` reports to the header writer.
  class ScryptRecipient < Recipient
    getter log_n : Int32

    @passphrase : Bytes

    # The default inspect would print the passphrase bytes.
    def inspect(io : IO) : Nil
      io << "#<" << self.class.name << " (secret hidden)>"
    end

    def to_s(io : IO) : Nil
      inspect(io)
    end

    def initialize(passphrase : String, @log_n : Int32 = Scrypt::DEFAULT_LOG_N)
      raise ArgumentError.new("log_n must be between 1 and #{Scrypt::MAX_LOG_N}") unless 1 <= @log_n <= Scrypt::MAX_LOG_N
      # As in Go: an empty passphrase protects nothing, and is nearly always an
      # unset variable or a cancelled prompt.
      raise Error.new("passphrase can't be empty") if passphrase.empty?
      # One slice for the whole lifetime of the recipient: wrapping never copies
      # the passphrase again.
      @passphrase = passphrase.to_slice
    end

    def scrypt? : Bool
      true
    end

    def wrap(file_key : Bytes) : Format::Stanza
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      salt = Random::Secure.random_bytes(Scrypt::SALT_SIZE)
      key = Scrypt.derive_passphrase_key(@passphrase, salt, @log_n)
      begin
        body = ChaCha20Poly1305.encrypt(key, ZERO_WRAP_NONCE.to_slice, file_key)
        Format::Stanza.new(SCRYPT_STANZA_TYPE, [Format.b64_encode(salt), @log_n.to_s], body)
      ensure
        Secure.zeroize(key)
      end
    end
  end

  # Escape hatch for stanza types this shard cannot wrap itself, such as an age
  # plugin or an ssh recipient: the caller performs the wrapping elsewhere (for
  # instance by running an age plugin binary) and hands the finished stanza in.
  #
  # `#wrap` IGNORES THE FILE KEY and returns exactly the stanza given at
  # construction. Nothing here checks that the stanza actually wraps the file
  # key the header is written for, so a mismatched stanza produces a file that
  # cannot be decrypted by anyone.
  class StanzaRecipient < Recipient
    getter type : String
    getter args : Array(String)
    getter body : Bytes

    # *postquantum* says this stanza keeps its secret from a quantum attacker.
    # The types this shard knows (`mlkem768x25519`, `mlkem768p256tagv2`,
    # `mlkem768p256tag`) are classified by name regardless of the flag. A
    # plugin-specific type cannot be classified by name, and an unflagged
    # unknown type counts as classical, so a caller handing in a post-quantum
    # stanza under a name this shard cannot classify must opt in here.
    # `Age.encrypt` refuses a post-quantum stanza next to a classical one,
    # because that would downgrade the file to the classical stanza.
    def initialize(@type : String, @args : Array(String), @body : Bytes, @postquantum : Bool = false)
    end

    def postquantum? : Bool
      @postquantum
    end

    def wrap(file_key : Bytes) : Format::Stanza
      # The file key is inspected but never used: the stanza handed in at
      # construction already wraps it, and only the caller knows how. Checking
      # the size still catches a caller that supplies a file key this stanza
      # cannot possibly wrap.
      raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes") unless file_key.size == FILE_KEY_SIZE

      Format::Stanza.new(@type, @args, @body)
    end
  end

  # Something that can recover a file key from the stanzas of a header.
  # Returns nil when no stanza is addressed to this identity.
  abstract class Identity
    abstract def unwrap(stanzas : Array(Format::Stanza)) : Bytes?

    # Identities hold secret key material, and the default inspect would print
    # every instance variable.
    def inspect(io : IO) : Nil
      io << "#<" << self.class.name << " (secret hidden)>"
    end

    def to_s(io : IO) : Nil
      inspect(io)
    end

    # Message used when no stanza in the header belongs to this identity. The
    # X25519 wording predates the multi-type API and is kept so callers matching
    # on it keep working.
    def no_match_message : String
      "No matching recipient found"
    end
  end

  # Native age identity (AGE-SECRET-KEY-1...).
  class X25519Identity < Identity
    getter public_key : PublicKey

    def no_match_message : String
      "No matching X25519 recipient found"
    end

    @secret_key : SecretKey
    @secret_key_bytes : Bytes
    @public_key_bytes : Bytes

    # Derives the public key, one X25519 scalar multiplication.
    def initialize(secret_key : SecretKey)
      hrp, bytes = Bech32.decode(secret_key.value)
      raise Error.new("Invalid identity key HRP: #{hrp}") unless hrp == "age-secret-key-"
      raise Error.new("Invalid identity key length") unless bytes.size == 32
      @secret_key = secret_key
      @secret_key_bytes = bytes
      @public_key_bytes = X25519.public_from_private(bytes)
      @public_key = PublicKey.new(Bech32.encode("age", @public_key_bytes))
    end

    # Reuses the public key the caller already holds instead of deriving it,
    # saving one scalar multiplication.
    def initialize(keypair : Keypair)
      secret_hrp, secret_bytes = Bech32.decode(keypair.secret_key.value)
      raise Error.new("Invalid identity key HRP: #{secret_hrp}") unless secret_hrp == "age-secret-key-"
      raise Error.new("Invalid identity key length") unless secret_bytes.size == 32
      public_hrp, public_bytes = Bech32.decode(keypair.public_key.value)
      raise Error.new("Invalid recipient key HRP: #{public_hrp}") unless public_hrp == "age"
      raise Error.new("Invalid recipient public key length") unless public_bytes.size == 32
      @secret_key = keypair.secret_key
      @secret_key_bytes = secret_bytes
      @public_key_bytes = public_bytes
      @public_key = keypair.public_key
    end

    def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
      stanzas.each do |stanza|
        next unless stanza.type == X25519_STANZA_TYPE

        # A malformed X25519 stanza is a broken header, not a stanza to skip
        # over: the spec makes these hard errors. Only a stanza that belongs to
        # another recipient ends the attempt quietly.
        raise Error.new("X25519 stanza must have exactly one argument") unless stanza.args.size == 1
        ephemeral_public = Format.b64_decode(stanza.args[0])
        raise Error.new("X25519 stanza ephemeral key must be 32 bytes") unless ephemeral_public.size == 32
        unless stanza.body.size == FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE
          raise Error.new("X25519 stanza body must be #{FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE} bytes")
        end

        begin
          wrap_key = X25519Wrap.key(@secret_key_bytes, ephemeral_public, ephemeral_public, @public_key_bytes)
          begin
            return ChaCha20Poly1305.decrypt(wrap_key, ZERO_WRAP_NONCE.to_slice, stanza.body)
          ensure
            Secure.zeroize(wrap_key)
          end
        rescue ex : LowOrderError
          # Go's X25519 unwrap returns a hard error here, not ErrIncorrectIdentity.
          raise ex
        rescue Error
          # Wrong recipient: a later stanza may still be ours.
          next
        end
      end
      nil
    end
  end

  # Passphrase identity. The work factor in the stanza is attacker controlled,
  # so it is capped: a hostile header could otherwise ask for a multi-gigabyte
  # scrypt run.
  class ScryptIdentity < Identity
    # The same ceiling the Go age CLI applies by default (its own comment calls
    # 22 about 15 seconds on a modern machine). Measured here on a release
    # build: 2^18 is about 0.6 s and 256 MiB, 2^21 about 5.6 s and 2.0 GiB, and
    # 2^22 about 11 s and 4.0 GiB. That memory number is the real cost of the
    # cap, and the reason it is a policy choice rather than a format constant: a
    # caller running somewhere with a tighter budget passes a smaller max_log_n
    # instead of editing this value.
    DEFAULT_MAX_LOG_N = 22

    @passphrase : Bytes

    def initialize(passphrase : String, @max_log_n : Int32 = DEFAULT_MAX_LOG_N)
      raise ArgumentError.new("max_log_n must be between 1 and #{Scrypt::MAX_LOG_N}") unless 1 <= @max_log_n <= Scrypt::MAX_LOG_N
      raise Error.new("passphrase can't be empty") if passphrase.empty?
      # One slice for the whole lifetime of the identity, as in ScryptRecipient.
      @passphrase = passphrase.to_slice
    end

    def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
      stanza = stanzas.find { |s| s.type == SCRYPT_STANZA_TYPE }
      return unless stanza
      raise Error.new("scrypt stanza must be the only stanza in the header") unless stanzas.size == 1

      raise Error.new("scrypt stanza must have two arguments") unless stanza.args.size == 2
      log_n = parse_work_factor(stanza.args[1])
      raise Error.new("scrypt work factor too large") if log_n > @max_log_n

      salt = Format.b64_decode(stanza.args[0])
      raise Error.new("scrypt stanza salt must be #{Scrypt::SALT_SIZE} bytes") unless salt.size == Scrypt::SALT_SIZE

      unless stanza.body.size == FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE
        raise Error.new("scrypt stanza body must be #{FILE_KEY_SIZE + ChaCha20Poly1305::TAG_SIZE} bytes")
      end

      key = Scrypt.derive_passphrase_key(@passphrase, salt, log_n)
      # Unlike X25519 there is no other stanza to fall back to, so a failed
      # authentication is the answer: the passphrase is wrong.
      begin
        ChaCha20Poly1305.decrypt(key, ZERO_WRAP_NONCE.to_slice, stanza.body)
      ensure
        Secure.zeroize(key)
      end
    end

    # The work factor is a decimal number with no sign and no leading zero
    # (Go matches `^[1-9][0-9]*$`). `String#to_i?` alone would take "+18" and
    # "018" for 18, giving one header several encodings.
    private def parse_work_factor(text : String) : Int32
      canonical = text.to_slice.all? { |byte| 0x30_u8 <= byte <= 0x39_u8 } && !text.starts_with?('0')
      log_n = canonical ? text.to_i? : nil
      raise Error.new("invalid scrypt work factor") unless log_n && log_n >= 1
      log_n
    end
  end
end
