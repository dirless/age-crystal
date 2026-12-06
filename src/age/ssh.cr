require "./format"
require "./hkdf"
require "./sha256"
require "./x25519"
require "./chacha20poly1305"
require "./rsa"
require "./recipients"
require "./secure"

module Age
  # SSH recipients, as described by the age specification.
  #
  # Only the encryption side is implemented. An ssh-ed25519 recipient is
  # converted to its X25519 equivalent because both keys live on the same
  # curve, so the age wrap is an ordinary X25519 exchange. Decryption needs
  # the OpenSSH private key format and SHA-512 (ed25519 seeds are hashed with
  # it), neither of which is implemented here yet.
  module SSH
    ED25519_TYPE = "ssh-ed25519"
    RSA_TYPE     = "ssh-rsa"

    ED25519_INFO = "age-encryption.org/v1/ssh-ed25519"
    RSA_INFO     = "age-encryption.org/v1/ssh-rsa"

    RSA_MIN_BITS = 2048

    # Wraps file_key for an SSH public key, choosing the stanza type from it.
    # Accepts an authorized_keys line ("ssh-ed25519 AAAA... comment") as well
    # as the bare base64 key body.
    def self.wrap(public_key : String, file_key : Bytes) : Format::Stanza
      wire = parse_public_key(public_key)
      case wire_type(wire)
      when ED25519_TYPE
        wrap_ed25519(wire, file_key)
      when RSA_TYPE
        wrap_rsa(wire, file_key)
      else
        raise Error.new("Unsupported SSH recipient type: #{wire_type(wire)}")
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
      fields = public_key.strip.split(Regex.new("\\s+"))
      raise Error.new("Invalid SSH public key: empty") if fields.empty?

      if fields[0] == ED25519_TYPE || fields[0] == RSA_TYPE
        raise Error.new("Invalid SSH public key: missing key body") if fields.size < 2
        wire = Format.b64_decode(fields[1])
      else
        wire = Format.b64_decode(fields[0])
      end

      type = wire_type(wire)
      unless type == ED25519_TYPE || type == RSA_TYPE
        raise Error.new("Unsupported SSH recipient type: #{type}")
      end

      validate(wire)
      wire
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

      begin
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
      modulus, _ = read_mpint(rest, 0)
      {modulus, exponent}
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

    # Adapter so an SSH public key can be used anywhere a Recipient is
    # accepted, including multi-recipient encryption.
    class Recipient < Age::Recipient
      getter public_key : String

      def initialize(@public_key : String)
        SSH.parse_public_key(@public_key)
      end

      def wrap(file_key : Bytes) : Format::Stanza
        SSH.wrap(@public_key, file_key)
      end
    end
  end
end
