require "./bech32"
require "./constant_time"
require "./sha256"
require "./hmac"
require "./x25519"
require "./hkdf"
require "./chacha20poly1305"
require "./stream"
require "./format"
require "./keys"

module Age
  class Error < Exception; end

  X25519_INFO     = "age-encryption.org/v1/X25519"
  HEADER_MAC_INFO = "header"
  FILE_KEY_SIZE   = 16

  private ZERO_NONCE = Bytes.new(12)

  def self.keygen : Keypair
    priv, pub = X25519.generate_keypair
    Keypair.new(
      PublicKey.new(Bech32.encode("age", pub)),
      SecretKey.new(Bech32.encode("age-secret-key-", priv).upcase)
    )
  end

  # Reconstruct a full Keypair from an existing secret key string.
  # Use this when you need the corresponding public key without
  # generating a brand-new keypair (e.g. re-enrollment with an existing key).
  def self.keypair_from_secret(secret_key : String) : Keypair
    sk = SecretKey.new(secret_key)
    Keypair.new(sk.public_key, sk)
  end

  def self.encrypt(data : Bytes, recipient : PublicKey) : Bytes
    output = IO::Memory.new(Stream.sealed_size(data.size) + 256)
    encrypt(IO::Memory.new(data), output, recipient)
    output.to_slice
  end

  def self.encrypt(data : String, recipient : PublicKey) : Bytes
    encrypt(data.to_slice, recipient)
  end

  # Streams an age file into output. Peak memory does not grow with the input.
  def self.encrypt(input : IO, output : IO, recipient : PublicKey) : Nil
    pub_bytes = decode_public_key(recipient)
    file_key = Random::Secure.random_bytes(FILE_KEY_SIZE)
    ephem_priv, ephem_pub = X25519.generate_keypair
    shared = X25519.shared_secret(ephem_priv, pub_bytes)

    wrap_key = HKDF.sha256(shared, concat(ephem_pub, pub_bytes), X25519_INFO.to_slice, 32)
    wrapped_key = ChaCha20Poly1305.encrypt(wrap_key, ZERO_NONCE, file_key)

    stanza = Format::Stanza.new("X25519", [Format.b64_encode(ephem_pub)], wrapped_key)
    output.write(Format.write_header([stanza], file_key).to_slice)
    Stream.encrypt(file_key, input, output)
  end

  def self.decrypt(ciphertext : Bytes, identity : SecretKey) : Bytes
    decrypt(ciphertext, Keypair.new(identity.public_key, identity))
  end

  # Same as decrypt(Bytes, SecretKey), but reuses the public key the caller
  # already has instead of deriving it, saving one X25519 scalar multiplication.
  def self.decrypt(ciphertext : Bytes, keypair : Keypair) : Bytes
    output = IO::Memory.new(ciphertext.size)
    decrypt(IO::Memory.new(ciphertext), output, keypair)
    output.to_slice
  end

  # Streams an age file from input into output. Peak memory does not grow with
  # the input, and nothing reaches output before the header MAC checks out.
  def self.decrypt(input : IO, output : IO, identity : SecretKey) : Nil
    decrypt(input, output, Keypair.new(identity.public_key, identity))
  end

  def self.decrypt(input : IO, output : IO, keypair : Keypair) : Nil
    sec_bytes = decode_secret_key(keypair.secret_key)
    pub_bytes = decode_public_key(keypair.public_key)

    stanzas, mac, header_for_mac = Format.read_header(input)

    file_key = unwrap_file_key(stanzas, sec_bytes, pub_bytes)
    raise Error.new("No matching X25519 recipient found") unless file_key

    verify_header_mac(file_key, header_for_mac, mac)
    Stream.decrypt(file_key, input, output)
  end

  def self.decrypt_string(ciphertext : Bytes, identity : SecretKey) : String
    String.new(decrypt(ciphertext, identity))
  end

  def self.decrypt_string(ciphertext : Bytes, keypair : Keypair) : String
    String.new(decrypt(ciphertext, keypair))
  end

  private def self.decode_public_key(key : PublicKey) : Bytes
    hrp, pub_bytes = Bech32.decode(key.value)
    raise Error.new("Invalid recipient key HRP: #{hrp}") unless hrp == "age"
    raise Error.new("Invalid recipient public key length") unless pub_bytes.size == 32
    pub_bytes
  end

  private def self.decode_secret_key(key : SecretKey) : Bytes
    hrp, sec_bytes = Bech32.decode(key.value)
    raise Error.new("Invalid identity key HRP: #{hrp}") unless hrp == "age-secret-key-"
    raise Error.new("Invalid identity key length") unless sec_bytes.size == 32
    sec_bytes
  end

  private def self.unwrap_file_key(
    stanzas : Array(Format::Stanza),
    sec_bytes : Bytes,
    pub_bytes : Bytes,
  ) : Bytes?
    stanzas.each do |s|
      next unless s.type == "X25519"
      next unless s.args.size == 1

      begin
        ephem_pub = Format.b64_decode(s.args[0])
        next unless ephem_pub.size == 32

        shared = X25519.shared_secret(sec_bytes, ephem_pub)
        wrap_key = HKDF.sha256(shared, concat(ephem_pub, pub_bytes), X25519_INFO.to_slice, 32)
        file_key = ChaCha20Poly1305.decrypt(wrap_key, ZERO_NONCE, s.body)
        return file_key if file_key.size == FILE_KEY_SIZE
      rescue Error
        next
      end
    end
    nil
  end

  private def self.verify_header_mac(file_key : Bytes, header_for_mac : String, mac : Bytes)
    hmac_key = HKDF.sha256(file_key, Bytes.empty, HEADER_MAC_INFO.to_slice, 32)
    expected_mac = HMAC.digest(hmac_key, header_for_mac.to_slice)
    raise Error.new("Header MAC verification failed") unless ConstantTime.eq(mac, expected_mac)
  end

  private def self.concat(a : Bytes, b : Bytes) : Bytes
    result = Bytes.new(a.size + b.size)
    a.copy_to(result)
    b.copy_to(result + a.size)
    result
  end
end
