require "./format"
require "./hkdf"
require "./sha256"
require "./sha512"
require "./x25519"
require "./chacha20poly1305"
require "./rsa"
require "./recipients"
require "./secure"
require "./constant_time"

module Age
  # SSH recipients and identities, as described by the age specification.
  #
  # An ssh-ed25519 recipient is converted to its X25519 equivalent because both
  # keys live on the same curve, so the age wrap is an ordinary X25519 exchange
  # with an extra tweak step. Decryption reads the OpenSSH private key container
  # (`openssh-key-v1`), derives the X25519 scalar from the ed25519 seed with
  # SHA-512, and reverses the exchange; ssh-rsa decryption reverses the OAEP
  # encryption with the private exponent.
  #
  # Passphrase-protected keys are not supported: bcrypt_pbkdf is a separate
  # piece of work, so the parser accepts only cipher "none" and KDF "none".
  module SSH
    ED25519_TYPE = "ssh-ed25519"
    RSA_TYPE     = "ssh-rsa"

    ED25519_INFO = "age-encryption.org/v1/ssh-ed25519"
    RSA_INFO     = "age-encryption.org/v1/ssh-rsa"

    # The whitespace that separates the fields of an authorized_keys line.
    KEY_FIELDS = /\s+/

    RSA_MIN_BITS = 2048
    # Decryption floor, matching crypto/rsa's default (GODEBUG rsa1024min):
    # Go refuses to encrypt below 2048 bits but still opens older 1024-bit files.
    RSA_MIN_DECRYPT_BITS = 1024
    # Public exponent ceiling, matching Go's x/crypto/ssh parseRSA, which
    # rejects an exponent wider than 24 bits ("exponent too large") next to
    # the RFC 4253 section 6.6 rule that e must be odd and at least 3.
    RSA_MAX_EXPONENT_BYTES = 3
    # How many ssh-rsa stanzas carrying this key's tag may fail before the file
    # is refused. The tag is computed from the public key, so anyone can fill a
    # 1 MiB header with a thousand matching stanzas, and each one costs a private
    # key operation: over a minute of CPU with a 4096-bit key. Two honest keys
    # share a tag once in 2^32, so no real file comes near this.
    RSA_MAX_ATTEMPTS = 8

    # OpenSSH private key armor and container markers.
    PRIVATE_KEY_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----"
    PRIVATE_KEY_END   = "-----END OPENSSH PRIVATE KEY-----"
    PRIVATE_KEY_MAGIC = "openssh-key-v1\0"

    # Cap on a key-supplied fragment quoted in an error message.
    FRAGMENT_LIMIT = Plugin::MessageText::FRAGMENT_LIMIT

    # Wraps file_key for an SSH public key, choosing the stanza type from it.
    # Accepts an authorized_keys line ("ssh-ed25519 AAAA... comment") as well
    # as the bare base64 key body.
    def self.wrap(public_key : String, file_key : Bytes) : Format::Stanza
      wrap_wire(parse_public_key(public_key), file_key)
    end

    # Wraps for an SSH public key that has already been parsed and validated.
    def self.wrap_wire(wire : Bytes, file_key : Bytes) : Format::Stanza
      type = wire_type(wire)
      case type
      when ED25519_TYPE
        wrap_ed25519(wire, file_key)
      when RSA_TYPE
        wrap_rsa(wire, file_key)
      else
        raise Error.new("Unsupported SSH recipient type: #{error_fragment(type)}")
      end
    end

    def self.wrap_ed25519(public_key : String, file_key : Bytes) : Format::Stanza
      wire = parse_public_key(public_key)
      raise Error.new("SSH public key is not an ed25519 key") unless wire_type(wire) == ED25519_TYPE
      wrap_ed25519(wire, file_key)
    end

    def self.wrap_rsa(public_key : String, file_key : Bytes) : Format::Stanza
      wire = parse_public_key(public_key)
      raise Error.new("SSH public key is not an RSA key") unless wire_type(wire) == RSA_TYPE
      wrap_rsa(wire, file_key)
    end

    # The recipient stanza tag: the first four bytes of SHA-256 over the SSH
    # public key wire encoding, base64 without padding.
    def self.tag(wire : Bytes) : String
      Format.b64_encode(SHA256.digest(wire)[0, 4])
    end

    # Returns the type string of an SSH public key wire encoding.
    def self.wire_type(wire : Bytes) : String
      type, _ = read_string(wire, 0)
      type
    end

    # Returns the SSH wire encoding of a supported public key, which is the
    # canonical form the age stanza uses as tag input.
    def self.parse_public_key(public_key : String) : Bytes
      raise Error.new("Invalid SSH public key: not valid UTF-8") unless public_key.valid_encoding?
      fields = public_key.strip.split(KEY_FIELDS)
      raise Error.new("Invalid SSH public key: empty") if fields.empty?

      if fields[0] == ED25519_TYPE || fields[0] == RSA_TYPE
        raise Error.new("Invalid SSH public key: missing key body") if fields.size < 2
        wire = Format.b64_decode_padded(fields[1])
      else
        wire = Format.b64_decode_padded(fields[0])
      end

      type = wire_type(wire)
      unless type == ED25519_TYPE || type == RSA_TYPE
        raise Error.new("Unsupported SSH recipient type: #{error_fragment(type)}")
      end
      if (fields[0] == ED25519_TYPE || fields[0] == RSA_TYPE) && fields[0] != type
        raise Error.new("SSH public key type #{error_fragment(fields[0])} does not match its key body (#{error_fragment(type)})")
      end

      validate(wire)
      type == RSA_TYPE ? canonical_rsa_wire(wire) : wire
    end

    # Rejects a key whose body does not match its declared type.
    private def self.validate(wire : Bytes) : Nil
      case wire_type(wire)
      when ED25519_TYPE
        _, rest = read_string(wire, 0)
        key, tail = read_bytes(rest, 0)
        raise Error.new("Invalid ssh-ed25519 public key length") unless key.size == 32
        raise Error.new("Trailing data in ssh-ed25519 public key") unless tail.empty?
      when RSA_TYPE
        parse_rsa(wire)
      end
    end

    private def self.wrap_ed25519(wire : Bytes, file_key : Bytes) : Format::Stanza
      u = ed25519_to_x25519(wire)
      ephem_private, ephem_public = X25519.generate_keypair
      begin
        # The ssh stanza differs from the X25519 one in two ways: the shared
        # secret is multiplied again by a key derived from the ssh public key
        # (the "tweak"), and the HKDF salt uses the converted Montgomery key
        # rather than the ssh wire encoding.
        shared = X25519.shared_secret(ephem_private, u)
        tweak = HKDF.sha256(Bytes.empty, wire, ED25519_INFO.to_slice, 32)
        tweaked = X25519.shared_secret(tweak, shared)

        salt = Bytes.new(ephem_public.size + u.size)
        ephem_public.copy_to(salt)
        u.copy_to(salt + ephem_public.size)
        wrap_key = HKDF.sha256(tweaked, salt, ED25519_INFO.to_slice, 32)

        body = ChaCha20Poly1305.encrypt(wrap_key, Bytes.new(12), file_key)
        Format::Stanza.new(ED25519_TYPE, [tag(wire), Format.b64_encode(ephem_public)], body)
      ensure
        Secure.zeroize(ephem_private, shared, tweak, tweaked, wrap_key, salt)
      end
    end

    private def self.wrap_rsa(wire : Bytes, file_key : Bytes) : Format::Stanza
      modulus, exponent = parse_rsa(wire)
      raise Error.new("RSA key size is too small") if RSA.bit_length(modulus) < RSA_MIN_BITS

      ciphertext = RSA.oaep_encrypt(modulus, exponent, file_key, RSA_INFO)
      Format::Stanza.new(RSA_TYPE, [tag(wire)], ciphertext)
    end

    # Parses the ssh-rsa wire encoding into its modulus and public exponent.
    # Both stay in mpint form; Age::RSA strips the redundant leading zero.
    private def self.parse_rsa(wire : Bytes) : {Bytes, Bytes}
      type, rest = read_string(wire, 0)
      raise Error.new("SSH public key is not an RSA key") unless type == RSA_TYPE

      exponent, rest = read_mpint(rest, 0)
      check_rsa_exponent(exponent)
      modulus, rest = read_mpint(rest, 0)
      raise Error.new("Trailing data in ssh-rsa public key") unless rest.empty?
      {modulus, exponent}
    end

    # Validates the public exponent of an ssh-rsa key the way Go's
    # x/crypto/ssh parseRSA does: odd, at least 3 (RFC 4253 section 6.6) and
    # at most 24 bits. e = 1 turns the OAEP block into the ciphertext itself,
    # so anyone holding the public key can undo the masking with public MGF1
    # and recover the file key; even exponents are never valid RSA, and a huge
    # exponent lets a crafted key choose the public modexp work. The exponent
    # is public, so plain arithmetic is fine here.
    private def self.check_rsa_exponent(exponent : Bytes) : Nil
      start = 0
      while start < exponent.size && exponent[start] == 0_u8
        start += 1
      end
      raise Error.new("Invalid ssh-rsa public exponent: too large") if exponent.size - start > RSA_MAX_EXPONENT_BYTES
      value = 0_u32
      (start...exponent.size).each { |i| value = (value << 8) | exponent[i] }
      unless value >= 3 && value.odd?
        raise Error.new("Invalid ssh-rsa public exponent: must be odd and at least 3")
      end
    end

    # Re-encodes an ssh-rsa wire key the way Go's `Marshal` does (minimal
    # mpints). age hashes that canonical form for the stanza tag, so a key
    # with redundant leading zeros must tag identically to its canonical twin.
    def self.canonical_rsa_wire(wire : Bytes) : Bytes
      modulus, exponent = parse_rsa(wire)
      io = IO::Memory.new
      write_string(io, RSA_TYPE.to_slice)
      write_string(io, canonical_mpint(exponent))
      write_string(io, canonical_mpint(modulus))
      io.to_slice
    end

    private def self.canonical_mpint(value : Bytes) : Bytes
      start = 0
      while start < value.size && value[start] == 0_u8
        start += 1
      end
      raise Error.new("Invalid SSH mpint: zero") if start == value.size
      magnitude = value[start, value.size - start]
      return magnitude unless magnitude[0] & 0x80_u8 != 0
      padded = Bytes.new(magnitude.size + 1)
      magnitude.copy_to(padded + 1)
      padded
    end

    private def self.write_string(io : IO, bytes : Bytes) : Nil
      io.write_bytes(bytes.size.to_u32, IO::ByteFormat::BigEndian)
      io.write(bytes)
    end

    # Makes a key-supplied fragment safe to interpolate into an error
    # message: control characters and invalid UTF-8 become U+FFFD, and the
    # fragment is truncated, so a hostile key cannot smuggle terminal escape
    # sequences or megabytes of text into a printed error.
    def self.error_fragment(text : String) : String
      Plugin::MessageText.fragment(text)
    end

    # Converts an ssh-ed25519 public key wire encoding to the X25519 public key
    # on the same curve. The conversion itself lives with the field arithmetic.
    def self.ed25519_to_x25519(wire : Bytes) : Bytes
      _, rest = read_string(wire, 0)
      key, _ = read_bytes(rest, 0)
      raise Error.new("Invalid ssh-ed25519 public key length") unless key.size == 32

      X25519.montgomery_from_ed25519(key)
    end

    # Reads one SSH string (a uint32 big-endian length prefix and its bytes).
    # Returns the value and the bytes that follow it.
    def self.read_string(bytes : Bytes, offset : Int32) : {String, Bytes}
      value, rest = read_bytes(bytes, offset)
      {String.new(value), rest}
    end

    # Reads one SSH string as raw bytes, without the UTF-8 conversion that
    # String.new would apply to a key that is binary by design.
    def self.read_bytes(bytes : Bytes, offset : Int32) : {Bytes, Bytes}
      start, stop = string_bounds(bytes, offset)
      {bytes[start, stop - start], bytes[stop, bytes.size - stop]}
    end

    # Reads one SSH mpint (a length-prefixed big-endian integer) as raw bytes.
    # A negative value is rejected because both SSH RSA parameters are positive.
    private def self.read_mpint(bytes : Bytes, offset : Int32) : {Bytes, Bytes}
      value, rest = read_bytes(bytes, offset)
      raise Error.new("Invalid SSH mpint: negative") if value.empty? || value[0] & 0x80_u8 != 0
      {value, rest}
    end

    private def self.string_bounds(bytes : Bytes, offset : Int32) : {Int32, Int32}
      raise Error.new("Truncated SSH key: missing length") if offset + 4 > bytes.size
      length = IO::ByteFormat::BigEndian.decode(UInt32, bytes[offset, 4])
      start = offset + 4
      finish = start.to_i64 + length
      raise Error.new("Truncated SSH key: string overruns buffer") if finish > bytes.size
      {start, finish.to_i32}
    end

    # Reads one big-endian uint32 and returns it with the bytes that follow.
    private def self.read_u32(bytes : Bytes, offset : Int32) : {UInt32, Bytes}
      raise Error.new("Truncated SSH key: missing uint32") if offset + 4 > bytes.size
      value = IO::ByteFormat::BigEndian.decode(UInt32, bytes[offset, 4])
      {value, bytes[offset + 4, bytes.size - offset - 4]}
    end

    # Fields of an unencrypted OpenSSH private key that decryption needs.
    # `public_wire` is the SSH wire encoding of the public key, which is the
    # tag input for both stanza types; the secret fields are copies so the
    # decoded container can be wiped as soon as parsing finishes.
    struct PrivateKey
      getter type : String
      getter public_wire : Bytes
      getter seed : Bytes
      getter modulus : Bytes
      getter private_exponent : Bytes
      getter prime_p : Bytes
      getter prime_q : Bytes
      getter iqmp : Bytes

      # The default inspect would print the seed and the RSA private parts.
      def inspect(io : IO) : Nil
        io << "#<" << self.class.name << " (secret hidden)>"
      end

      def to_s(io : IO) : Nil
        inspect(io)
      end

      def initialize(
        @type : String,
        @public_wire : Bytes,
        @seed : Bytes = Bytes.empty,
        @modulus : Bytes = Bytes.empty,
        @private_exponent : Bytes = Bytes.empty,
        @prime_p : Bytes = Bytes.empty,
        @prime_q : Bytes = Bytes.empty,
        @iqmp : Bytes = Bytes.empty,
      )
      end
    end

    # Parses an unencrypted `openssh-key-v1` private key from its PEM armor.
    #
    # The supported key types are the two age has a stanza for, ed25519 and RSA,
    # and the only supported storage is the unencrypted container (cipher
    # "none", KDF "none"). Every malformed input raises `Age::Error`, never an
    # indexing or argument error.
    def self.parse_private_key(pem : String) : PrivateKey
      blob = decode_pem(pem)
      begin
        parse_container(blob)
      ensure
        # The container holds the seed and the RSA private parameters; the
        # fields handed back are copies, so the original is wiped here.
        Secure.zeroize(blob)
      end
    end

    # Strips the PEM armor and decodes the base64 body, which may be wrapped at
    # any column and may contain blank lines anywhere.
    private def self.decode_pem(pem : String) : Bytes
      begin_index = pem.index(PRIVATE_KEY_BEGIN)
      raise Error.new("Invalid SSH private key: missing BEGIN line") unless begin_index
      body_start = begin_index + PRIVATE_KEY_BEGIN.size
      end_index = pem.index(PRIVATE_KEY_END, body_start)
      raise Error.new("Invalid SSH private key: missing END line") unless end_index

      body = pem[body_start, end_index - body_start]
      compact = String.build(body.bytesize) do |io|
        body.each_byte do |byte|
          io.write_byte(byte) unless byte == 0x20_u8 || (byte >= 0x09_u8 && byte <= 0x0d_u8)
        end
      end
      raise Error.new("Invalid SSH private key: empty body") if compact.empty?

      Format.b64_decode_padded(compact)
    end

    # Walks the container: magic, cipher, KDF, KDF options, key count, public
    # blob, then the private blob with its two check integers.
    private def self.parse_container(blob : Bytes) : PrivateKey
      magic = PRIVATE_KEY_MAGIC.to_slice
      raise Error.new("Invalid SSH private key: bad magic") if blob.size < magic.size
      raise Error.new("Invalid SSH private key: bad magic") unless blob[0, magic.size] == magic

      cipher, rest = read_string(blob, magic.size)
      kdf, rest = read_string(rest, 0)
      kdf_options, rest = read_bytes(rest, 0)
      unless cipher == "none" && kdf == "none"
        raise Error.new(
          "Passphrase-protected SSH keys are not supported (cipher #{error_fragment(cipher)}, KDF #{error_fragment(kdf)})")
      end
      raise Error.new("Invalid SSH private key: KDF options must be empty") unless kdf_options.empty?

      count, rest = read_u32(rest, 0)
      raise Error.new("SSH private key must contain exactly one key") unless count == 1
      public_wire, rest = read_bytes(rest, 0)
      # x/crypto/ssh ignores anything after the private block, and so does this.
      private_blob, _rest = read_bytes(rest, 0)

      check1, rest = read_u32(private_blob, 0)
      check2, rest = read_u32(rest, 0)
      raise Error.new("Invalid SSH private key: check bytes do not match") unless check1 == check2

      key_type, rest = read_string(rest, 0)
      unless key_type == wire_type(public_wire)
        raise Error.new("SSH private key type does not match its public key")
      end

      case key_type
      when ED25519_TYPE
        parse_ed25519_private(public_wire, rest)
      when RSA_TYPE
        parse_rsa_private(public_wire, rest)
      else
        raise Error.new("Unsupported SSH private key type: #{error_fragment(key_type)}")
      end
    end

    # What follows the comment is block padding: 1, 2, 3, ..., as
    # x/crypto/ssh checkOpenSSHKeyPadding requires. Like Go, the length is not
    # capped, so keys padded to a larger block size by other tools still load.
    private def self.check_padding(padding : Bytes) : Nil
      valid = true
      padding.each_with_index { |byte, i| valid = false unless byte == i + 1 }
      raise Error.new("Invalid SSH private key: bad padding") unless valid
    end

    # The ed25519 private value is the 32-byte seed followed by the public key;
    # only the seed is needed, and the X25519 scalar comes from hashing it.
    private def self.parse_ed25519_private(public_wire : Bytes, bytes : Bytes) : PrivateKey
      public_key, rest = read_bytes(bytes, 0)
      raise Error.new("Invalid ssh-ed25519 private key: public key length") unless public_key.size == 32
      private_key, rest = read_bytes(rest, 0)
      raise Error.new("Invalid ssh-ed25519 private key: private key length") unless private_key.size == 64
      _comment, rest = read_string(rest, 0)
      check_padding(rest)

      _, wire_rest = read_string(public_wire, 0)
      outer_key, outer_tail = read_bytes(wire_rest, 0)
      unless outer_key.size == 32 && outer_tail.empty?
        raise Error.new("Invalid ssh-ed25519 public key in private key container")
      end
      unless ConstantTime.eq(outer_key, public_key) && ConstantTime.eq(private_key[32, 32], public_key)
        raise Error.new("SSH private key and public key do not match")
      end

      PrivateKey.new(ED25519_TYPE, public_wire.dup, seed: private_key[0, 32].dup)
    end

    # The RSA private blob carries six mpints after the key type: n, e, d,
    # iqmp, p, q and then the comment. n and d drive the exponentiation; the
    # Chinese remainder parameters let decryption split it into two half-size
    # ones.
    private def self.parse_rsa_private(public_wire : Bytes, bytes : Bytes) : PrivateKey
      modulus, rest = read_mpint(bytes, 0)
      public_exponent, rest = read_mpint(rest, 0)
      # The embedded exponent is checked even though it must match the outer
      # key below, so a bad value is named as such instead of surfacing as a
      # generic mismatch.
      check_rsa_exponent(public_exponent)
      private_exponent, rest = read_mpint(rest, 0)
      iqmp, rest = read_mpint(rest, 0)
      prime_p, rest = read_mpint(rest, 0)
      prime_q, rest = read_mpint(rest, 0)
      _comment, rest = read_string(rest, 0)
      check_padding(rest)

      embedded = IO::Memory.new
      write_string(embedded, RSA_TYPE.to_slice)
      write_string(embedded, canonical_mpint(public_exponent))
      write_string(embedded, canonical_mpint(modulus))
      unless canonical_rsa_wire(public_wire) == embedded.to_slice
        raise Error.new("SSH private key and public key do not match")
      end

      PrivateKey.new(RSA_TYPE, public_wire.dup,
        modulus: modulus.dup, private_exponent: private_exponent.dup,
        prime_p: prime_p.dup, prime_q: prime_q.dup, iqmp: iqmp.dup)
    end

    # Adapter so an SSH public key can be used anywhere a Recipient is
    # accepted, including multi-recipient encryption.
    class Recipient < Age::Recipient
      getter public_key : String

      @wire : Bytes

      def initialize(@public_key : String)
        @wire = SSH.parse_public_key(@public_key)
      end

      def wrap(file_key : Bytes) : Format::Stanza
        SSH.wrap_wire(@wire, file_key)
      end
    end

    # Reads an unencrypted OpenSSH private key and unwraps the ssh stanzas
    # addressed to it. The key type in the container decides the stanza type:
    # an ed25519 key resolves `ssh-ed25519` stanzas and an RSA key resolves
    # `ssh-rsa` ones.
    #
    # The math mirrors `wrap_ed25519` exactly: the same tag over the SSH public
    # key wire encoding, the same tweak over that wire encoding, and the same
    # HKDF salt of ephemeral || converted key. Anything else would not decrypt
    # stanzas written by the `age` CLI.
    class Identity < Age::Identity
      @type : String
      @public_wire : Bytes
      @tag : Bytes # canonical tag string as bytes, compared byte for byte
      @x25519_private : Bytes
      @x25519_public : Bytes
      @rsa_modulus : Bytes
      @rsa_private_exponent : Bytes
      @rsa_crt : RSA::CrtParameters?
      @ed25519_tweak : Bytes

      # *private_key* is the whole PEM text, armor included.
      def initialize(private_key : String)
        parsed = SSH.parse_private_key(private_key)
        @type = parsed.type
        @public_wire = parsed.type == RSA_TYPE ? SSH.canonical_rsa_wire(parsed.public_wire) : parsed.public_wire
        @tag = SSH.tag(@public_wire).to_slice
        @x25519_private = Bytes.empty
        @x25519_public = Bytes.empty
        @rsa_modulus = parsed.modulus
        @rsa_private_exponent = parsed.private_exponent
        @rsa_crt = nil
        @ed25519_tweak = Bytes.empty

        case @type
        when ED25519_TYPE
          @x25519_private = clamp_ed25519_scalar(parsed.seed)
          # The seed itself is not kept, only the X25519 scalar derived from it.
          Secure.zeroize(parsed.seed)
          @x25519_public = SSH.ed25519_to_x25519(@public_wire)
          # The tweak depends only on the public key, so it is the same for
          # every stanza and is computed once here.
          @ed25519_tweak = HKDF.sha256(
            Bytes.empty, @public_wire, ED25519_INFO.to_slice, ChaCha20Poly1305::KEY_SIZE)
        when RSA_TYPE
          # Lower than the encryption floor on purpose: Go only refuses to
          # encrypt below 2048 bits, and crypto/rsa itself stops at 1024, so a
          # legacy 1024 to 2047 bit key can still open files that exist.
          raise Error.new("RSA key size is too small") if RSA.bit_length(@rsa_modulus) < RSA_MIN_DECRYPT_BITS
          unless parsed.prime_p.empty? || parsed.prime_q.empty? || parsed.iqmp.empty?
            # Kept for the lifetime of the identity so a decryption does not
            # re-parse the key. It is checked against the modulus before use and
            # ignored when it does not check out, so a bad hint costs speed, not
            # correctness.
            @rsa_crt = RSA::CrtParameters.new(parsed.prime_p, parsed.prime_q, parsed.iqmp)
          end
        else
          raise Error.new("Unsupported SSH private key type: #{SSH.error_fragment(@type)}")
        end
      end

      def no_match_message : String
        "No matching SSH recipient found"
      end

      def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
        case @type
        when ED25519_TYPE
          unwrap_ed25519(stanzas)
        when RSA_TYPE
          unwrap_rsa(stanzas)
        end
      end

      # An ssh-ed25519 stanza carries the recipient tag and the ephemeral
      # X25519 public key, and its body is the file key sealed under the wrap
      # key. A stanza for another recipient is skipped quietly, and so is one
      # whose body does not authenticate; a structurally broken stanza is a
      # hard error because the header itself is invalid.
      private def unwrap_ed25519(stanzas : Array(Format::Stanza)) : Bytes?
        stanzas.each do |stanza|
          next unless stanza.type == ED25519_TYPE

          raise Error.new("ssh-ed25519 stanza must have exactly two arguments") unless stanza.args.size == 2
          ephemeral_public = Format.b64_decode(stanza.args[1])
          raise Error.new("ssh-ed25519 stanza ephemeral key must be 32 bytes") unless ephemeral_public.size == 32
          next unless tag_matches?(stanza.args[0])

          begin
            return unwrap_ed25519_body(ephemeral_public, stanza.body)
          rescue ex : LowOrderError
            # Go returns a hard error for a low-order share once the tag matched.
            raise ex
          rescue Error
            # The tag matched but the body is the wrong size or did not
            # authenticate (ChaCha20Poly1305.decrypt raises Age::Error for both,
            # as Go's AEAD open does). Treat the stanza as not ours so a later one
            # still gets a chance, the same way X25519Identity handles a wrong
            # recipient.
            next
          end
        end
        nil
      end

      private def unwrap_ed25519_body(ephemeral_public : Bytes, body : Bytes) : Bytes
        shared = X25519.shared_secret(@x25519_private, ephemeral_public)
        tweaked = X25519.shared_secret(@ed25519_tweak, shared)

        salt = Bytes.new(ephemeral_public.size + @x25519_public.size)
        ephemeral_public.copy_to(salt)
        @x25519_public.copy_to(salt + ephemeral_public.size)
        wrap_key = HKDF.sha256(tweaked, salt, ED25519_INFO.to_slice, ChaCha20Poly1305::KEY_SIZE)

        ChaCha20Poly1305.decrypt(wrap_key, ZERO_WRAP_NONCE.to_slice, body)
      ensure
        Secure.zeroize(shared, tweaked, salt, wrap_key)
      end

      # An ssh-rsa stanza carries only the recipient tag; the body is the file
      # key OAEP encrypted to the RSA public key. The tag is only a 4-byte
      # hint and can collide with another of the user's keys, so, as in Go
      # (ErrIncorrectIdentity, pinned by TestSSHRSAFingerprintCollision), an
      # OAEP failure after a matching tag skips the stanza and a later one may
      # still match. A wrong argument count stays a hard error; a malformed tag
      # just does not match.
      private def unwrap_rsa(stanzas : Array(Format::Stanza)) : Bytes?
        attempts = 0
        stanzas.each do |stanza|
          next unless stanza.type == RSA_TYPE

          raise Error.new("ssh-rsa stanza must have exactly one argument") unless stanza.args.size == 1
          next unless tag_matches?(stanza.args[0])

          attempts += 1
          raise Error.new("Too many ssh-rsa stanzas match this key but do not decrypt") if attempts > RSA_MAX_ATTEMPTS
          begin
            return RSA.oaep_decrypt(@rsa_modulus, @rsa_private_exponent, stanza.body, RSA_INFO, @rsa_crt)
          rescue Error
            next
          end
        end
        nil
      end

      # True when a stanza's tag argument is the canonical tag string (unpadded
      # base64 of the first four bytes of SHA-256 over the SSH public key wire
      # encoding). As in Go, the argument is compared as a string, never
      # decoded: a non-canonical, non-base64 or wrong-length tag is simply not
      # ours and the stanza is skipped. The comparison is constant time.
      private def tag_matches?(argument : String) : Bool
        ConstantTime.eq(argument.to_slice, @tag)
      end

      # The X25519 scalar for an ed25519 seed is SHA-512(seed)[0, 32], clamped
      # exactly as the ladder clamps its input (RFC 7748 section 5). The ladder
      # clamps again on every use, so this is not load-bearing for correctness;
      # keeping the stored scalar canonical is what the spec checks against.
      private def clamp_ed25519_scalar(seed : Bytes) : Bytes
        digest = SHA512.digest(seed)
        scalar = Bytes.new(32)
        digest[0, 32].copy_to(scalar)
        Secure.zeroize(digest)

        scalar[0] &= 248_u8
        scalar[31] &= 127_u8
        scalar[31] |= 64_u8
        scalar
      end
    end
  end
end
