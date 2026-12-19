require "./bech32"
require "./constant_time"
require "./secure"
require "./sha256"
require "./hmac"
require "./x25519"
require "./hkdf"
require "./scrypt"
require "./chacha20poly1305"
require "./stream"
require "./format"
require "./armor"
require "./ssh"
require "./keys"
require "./recipients"
require "./plugin"
require "./sha3"
require "./mlkem"
require "./p256"
require "./hpke"
require "./p256tag"
require "./p256tagv2"
require "./mlkem768p256tagv2"
require "./mlkem768x25519"

module Age
  class Error < Exception; end

  # An X25519 operation hit a low-order point (all-zero shared secret). Still an
  # Age::Error, but identities must not treat it as "wrong recipient": Go's
  # age aborts decryption on it instead of trying the next stanza.
  class LowOrderError < Error; end

  X25519_INFO     = "age-encryption.org/v1/X25519"
  HEADER_MAC_INFO = "header"
  FILE_KEY_SIZE   = 16

  # Stanza types the post-quantum mixing check knows by name. A plugin can
  # invent its own stanza types, which no name list can keep up with, so an
  # unknown type counts as classical unless the recipient that produced it is
  # flagged `postquantum:`. Guessing the other way would refuse legitimate
  # classical plugin headers; see `postquantum_stanza?`.
  POSTQUANTUM_STANZA_TYPES = {
    MLKEM768X25519_STANZA_TYPE, MLKEM768P256TAGV2_STANZA_TYPE, MLKEM768P256TAG_STANZA_TYPE,
  }
  CLASSICAL_STANZA_TYPES = {
    X25519_STANZA_TYPE, SCRYPT_STANZA_TYPE, SSH::ED25519_TYPE, SSH::RSA_TYPE,
    P256TAG_STANZA_TYPE, P256TAGV2_STANZA_TYPE,
  }

  def self.keygen : Keypair
    priv, pub = X25519.generate_keypair
    begin
      Keypair.new(
        PublicKey.new(Bech32.encode("age", pub)),
        SecretKey.new(Bech32.encode("age-secret-key-", priv).upcase)
      )
    ensure
      Secure.zeroize(priv)
    end
  end

  # Generates a post-quantum (mlkem768x25519, X-Wing) keypair: an `age1pq1...`
  # public key and an `AGE-SECRET-KEY-PQ-1...` secret key. The result works with
  # the same encrypt, decrypt and keypair_from_secret entry points as keygen.
  # A post-quantum key cannot be mixed with classical recipients in one file.
  def self.keygen_pq : Keypair
    seed = Random::Secure.random_bytes(MLKEM768X25519_IDENTITY_SIZE)
    begin
      secret = SecretKey.new(Bech32.encode(MLKEM768X25519_IDENTITY_HRP, seed).upcase)
    ensure
      Secure.zeroize(seed)
    end
    Keypair.new(secret)
  end

  # Reconstruct a full Keypair from an existing secret key string.
  # Use this when you need the corresponding public key without
  # generating a brand-new keypair (e.g. re-enrollment with an existing key).
  def self.keypair_from_secret(secret_key : String) : Keypair
    Keypair.new(SecretKey.new(secret_key))
  end

  # Encrypts to a single native age recipient.
  def self.encrypt(data : Bytes, recipient : PublicKey, armor : Bool = false) : Bytes
    encrypt(data, [recipient], armor: armor)
  end

  def self.encrypt(data : String, recipient : PublicKey, armor : Bool = false) : Bytes
    encrypt(data.to_slice, recipient, armor: armor)
  end

  # Encrypts to several recipients at once. Every recipient gets its own stanza
  # wrapping the same file key, so any one of the matching identities decrypts.
  def self.encrypt(data : Bytes, recipients : Array(PublicKey), armor : Bool = false) : Bytes
    encrypt(data, recipients.map { |recipient| recipient_for(recipient) }, armor: armor)
  end

  def self.encrypt(data : String, recipients : Array(PublicKey), armor : Bool = false) : Bytes
    encrypt(data.to_slice, recipients, armor: armor)
  end

  # Encrypts to any mix of recipient types, including passphrase recipients.
  def self.encrypt(data : Bytes, recipients : Enumerable(Recipient), armor : Bool = false) : Bytes
    output = IO::Memory.new(buffer_capacity(armor ? Armor.encoded_size_estimate(data.size) : Stream.sealed_size(data.size) + 1024))
    encrypt(IO::Memory.new(data), output, recipients, armor: armor)
    output.to_slice
  end

  def self.encrypt(data : String, recipients : Enumerable(Recipient), armor : Bool = false) : Bytes
    encrypt(data.to_slice, recipients, armor: armor)
  end

  # Single-recipient forms, so a caller holding one SSH or plugin recipient does
  # not have to wrap it in an array just to disambiguate the overload.
  def self.encrypt(data : Bytes, recipient : Recipient, armor : Bool = false) : Bytes
    encrypt(data, [recipient], armor: armor)
  end

  def self.encrypt(data : String, recipient : Recipient, armor : Bool = false) : Bytes
    encrypt(data.to_slice, [recipient], armor: armor)
  end

  # Encrypts with a passphrase (scrypt stanza). The work factor is the base-two
  # logarithm of scrypt's N; 18 matches the age CLI default.
  #
  # A string that looks like an age or SSH key is refused: it is far more likely
  # a recipient that was not wrapped in `PublicKey` or `SSH::Recipient`, and
  # using a public key as the passphrase would let anyone who knows it decrypt.
  # Pass a `ScryptRecipient` to use such a string as a passphrase on purpose.
  def self.encrypt(
    data : Bytes,
    passphrase : String,
    armor : Bool = false,
    log_n : Int32 = Scrypt::DEFAULT_LOG_N,
  ) : Bytes
    encrypt(data, [passphrase_recipient(passphrase, log_n)], armor: armor)
  end

  def self.encrypt(
    data : String,
    passphrase : String,
    armor : Bool = false,
    log_n : Int32 = Scrypt::DEFAULT_LOG_N,
  ) : Bytes
    encrypt(data.to_slice, passphrase, armor: armor, log_n: log_n)
  end

  # Streams an age file into output. Peak memory does not grow with the input.
  def self.encrypt(input : IO, output : IO, recipient : PublicKey, armor : Bool = false) : Nil
    encrypt(input, output, [recipient], armor: armor)
  end

  def self.encrypt(input : IO, output : IO, recipients : Array(PublicKey), armor : Bool = false) : Nil
    encrypt(input, output, recipients.map { |recipient| recipient_for(recipient) }, armor: armor)
  end

  def self.encrypt(input : IO, output : IO, recipient : Recipient, armor : Bool = false) : Nil
    encrypt(input, output, [recipient], armor: armor)
  end

  def self.encrypt(
    input : IO,
    output : IO,
    passphrase : String,
    armor : Bool = false,
    log_n : Int32 = Scrypt::DEFAULT_LOG_N,
  ) : Nil
    encrypt(input, output, [passphrase_recipient(passphrase, log_n)], armor: armor)
  end

  # Streams an age file to several recipients. With armor: true the whole file,
  # header and payload, is written as base64 wrapped at 64 columns.
  def self.encrypt(input : IO, output : IO, recipients : Enumerable(Recipient), armor : Bool = false) : Nil
    return encrypt_unarmored(input, output, recipients) unless armor

    writer = Armor::Writer.new(output)
    encrypt_unarmored(input, writer, recipients)
    writer.finish
  end

  def self.decrypt(ciphertext : Bytes, identity : SecretKey) : Bytes
    decrypt(ciphertext, identity_for(identity))
  end

  # Same as decrypt(Bytes, SecretKey), but reuses the public key the caller
  # already has instead of deriving it, saving one X25519 scalar multiplication.
  def self.decrypt(ciphertext : Bytes, keypair : Keypair) : Bytes
    decrypt(ciphertext, identity_for(keypair))
  end

  # Decrypts with a passphrase (scrypt stanza).
  def self.decrypt(ciphertext : Bytes, passphrase : String) : Bytes
    decrypt(ciphertext, ScryptIdentity.new(passphrase))
  end

  def self.decrypt(ciphertext : Bytes, identity : Identity) : Bytes
    output = IO::Memory.new(ciphertext.size)
    decrypt(IO::Memory.new(ciphertext), output, identity)
    output.to_slice
  end

  def self.decrypt_string(ciphertext : Bytes, identity : SecretKey | Keypair) : String
    String.new(decrypt(ciphertext, identity))
  end

  def self.decrypt_string(ciphertext : Bytes, passphrase : String) : String
    String.new(decrypt(ciphertext, passphrase))
  end

  def self.decrypt_string(ciphertext : Bytes, identity : Identity) : String
    String.new(decrypt(ciphertext, identity))
  end

  # Streams an age file from input into output. Peak memory does not grow with
  # the input, and nothing reaches output before the header MAC checks out.
  # Armored input is detected and decoded on the fly.
  def self.decrypt(input : IO, output : IO, identity : SecretKey) : Nil
    decrypt(input, output, identity_for(identity))
  end

  def self.decrypt(input : IO, output : IO, keypair : Keypair) : Nil
    decrypt(input, output, identity_for(keypair))
  end

  def self.decrypt(input : IO, output : IO, passphrase : String) : Nil
    decrypt(input, output, ScryptIdentity.new(passphrase))
  end

  def self.decrypt(input : IO, output : IO, identity : Identity) : Nil
    input = Armor.detect(input)
    stanzas, mac, header_for_mac = Format.read_header(input)

    file_key = identity.unwrap(stanzas)
    raise Error.new(identity.no_match_message) unless file_key

    begin
      # Every age file key is 16 bytes. Most stanza types fix that through the
      # body size, but an ssh stanza body (or a caller's own Identity) can carry
      # any length, down to an empty key, so it is checked once for all of them.
      unless file_key.size == FILE_KEY_SIZE
        raise Error.new("Invalid file key size: expected #{FILE_KEY_SIZE} bytes, got #{file_key.size}")
      end
      verify_header_mac(file_key, header_for_mac, mac)
      Stream.decrypt(file_key, input, output)
    ensure
      Secure.zeroize(file_key)
    end
  end

  private def self.passphrase_recipient(passphrase : String, log_n : Int32) : ScryptRecipient
    if key_like?(passphrase)
      raise Error.new(
        "This passphrase looks like an age or SSH key. To encrypt to a key, pass an Age::PublicKey " \
        "or an Age::Recipient; to really use it as a passphrase, pass an Age::ScryptRecipient")
    end
    ScryptRecipient.new(passphrase, log_n)
  end

  # Shortest "age1..." string taken for a key. A native recipient is 62
  # characters; the margin still catches a truncated paste, and no plausible
  # passphrase starts with "age1" and runs this long without a space.
  private KEY_LIKE_SIZE = 40

  # Whether *text* is, or contains, an age or SSH key. Typos count: a key with a
  # bad checksum is still not a passphrase. Compares bytes, because a passphrase
  # need not be valid UTF-8.
  private def self.key_like?(text : String) : Bool
    return true if text.includes?("AGE-SECRET-KEY-") || text.includes?("AGE-PLUGIN-")
    return true if text.includes?("-----BEGIN OPENSSH PRIVATE KEY-----")
    stripped = text.strip
    return true if stripped.starts_with?("ssh-ed25519 AAAA") || stripped.starts_with?("ssh-rsa AAAA")
    stripped.starts_with?("age1") && stripped.bytesize >= KEY_LIKE_SIZE &&
      stripped.to_slice.all? { |byte| 0x21_u8 <= byte <= 0x7e_u8 }
  end

  # Picks the recipient type from the key's HRP: age1pq1... is post-quantum,
  # everything else is X25519 (and validated as such).
  private def self.recipient_for(key : PublicKey) : Recipient
    if key.value.starts_with?("age1pq1")
      MLKEM768X25519Recipient.new(key)
    else
      X25519Recipient.new(key)
    end
  end

  private def self.identity_for(key : SecretKey) : Identity
    key.post_quantum? ? MLKEM768X25519Identity.new(key.value) : X25519Identity.new(key)
  end

  # Post-quantum keypairs reuse one cached identity (see Keypair#identity);
  # a bare SecretKey has nowhere to keep one, so hold a Keypair to amortise.
  private def self.identity_for(keypair : Keypair) : Identity
    keypair.identity
  end

  private def self.encrypt_unarmored(input : IO, output : IO, recipients : Enumerable(Recipient)) : Nil
    list = recipients.to_a
    raise Error.new("At least one recipient is required") if list.empty?
    if list.size > 1 && list.any?(&.scrypt?)
      raise Error.new("An scrypt recipient must be the only recipient for a file")
    end
    if list.any?(&.postquantum?) && !list.all?(&.postquantum?)
      raise Error.new("A post-quantum recipient cannot be mixed with a classical recipient")
    end

    file_key = Random::Secure.random_bytes(FILE_KEY_SIZE)
    begin
      # A plain flat_map cannot carry which recipient produced which stanza,
      # and that is what classifies a plugin-specific stanza type (see
      # `postquantum_stanza?`). A plugin may still return several stanzas for
      # one file key, and every one of them has to reach the header.
      stanzas = [] of Format::Stanza
      postquantum_count = 0
      list.each do |recipient|
        produced = recipient.wrap_all(file_key)
        # Writing the file anyway would lock this recipient out of it silently.
        raise Error.new("#{recipient.class} produced no recipient stanza") if produced.empty?
        produced.each do |stanza|
          postquantum_count += 1 if postquantum_stanza?(stanza, recipient.postquantum?)
        end
        stanzas.concat(produced)
      end
      validate_stanzas(stanzas, postquantum_count)
      output.write(checked_header(stanzas, file_key).to_slice)
      Stream.encrypt(file_key, input, output)
    ensure
      Secure.zeroize(file_key)
    end
  end

  # Refuses a stanza list the header format cannot hold, before anything is
  # written. The mixing checks run on the produced stanzas because passthrough
  # and plugin recipients do not report `scrypt?` or `postquantum?` for what
  # they actually wrapped, and per-recipient checks cannot cover a
  # multi-stanza plugin.
  private def self.validate_stanzas(stanzas : Array(Format::Stanza), postquantum_count : Int32) : Nil
    # An scrypt stanza must be alone in the header, as the age spec requires.
    if stanzas.size > 1 && stanzas.any? { |stanza| stanza.type == "scrypt" }
      raise Error.new("An scrypt stanza must be the only stanza in a header")
    end
    # A post-quantum stanza next to a classical one downgrades the file to the
    # classical stanza.
    if postquantum_count > 0 && postquantum_count < stanzas.size
      raise Error.new("A post-quantum stanza cannot be mixed with a classical stanza")
    end
    # The parser (and Go's) refuses files past these caps, so the writer must
    # not produce them.
    if stanzas.size > Format::MAX_STANZAS
      raise Error.new("A header cannot hold more than #{Format::MAX_STANZAS} recipient stanzas")
    end
    stanzas.each do |stanza|
      if stanza.args.size > Format::MAX_STANZA_ARGS
        raise Error.new("A stanza cannot have more than #{Format::MAX_STANZA_ARGS} arguments")
      end
    end
  end

  # Serialises the header and refuses to hand one to the output that
  # `read_header` would stop reading halfway through.
  private def self.checked_header(stanzas : Array(Format::Stanza), file_key : Bytes) : String
    header = Format.write_header(stanzas, file_key)
    if header.bytesize > Format::MAX_HEADER_SIZE
      raise Error.new("A header cannot exceed #{Format::MAX_HEADER_SIZE} bytes")
    end
    header
  end

  # Whether a produced stanza counts as post-quantum for the mixing check.
  # Known type names decide it. A plugin-specific type cannot be classified
  # by name, so it counts as post-quantum only when the recipient that
  # produced it is flagged (`postquantum:` on `Plugin::Recipient` or
  # `StanzaRecipient`); an unflagged unknown type is classical.
  private def self.postquantum_stanza?(stanza : Format::Stanza, flagged : Bool) : Bool
    if POSTQUANTUM_STANZA_TYPES.includes?(stanza.type)
      true
    elsif CLASSICAL_STANZA_TYPES.includes?(stanza.type)
      false
    else
      flagged
    end
  end

  private def self.verify_header_mac(file_key : Bytes, header_for_mac : String, mac : Bytes)
    hmac_key = HKDF.sha256(file_key, Bytes.empty, HEADER_MAC_INFO.to_slice, 32)
    begin
      expected_mac = HMAC.digest(hmac_key, header_for_mac.to_slice)
      raise Error.new("Header MAC verification failed") unless ConstantTime.eq(mac, expected_mac)
    ensure
      Secure.zeroize(hmac_key)
    end
  end
end
