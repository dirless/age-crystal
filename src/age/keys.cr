module Age
  # Wraps a native age public key string (age1...).
  # Compatible with the age CLI and filippo.io/age Go library.
  struct PublicKey
    PUBLIC_KEY_PREFIX = "age1"

    getter value : String

    def initialize(@value : String)
      raise Age::Error.new("Invalid public key format: must start with '#{PUBLIC_KEY_PREFIX}'") \
        unless @value.starts_with?(PUBLIC_KEY_PREFIX)
    end

    def to_s(io : IO)
      io << @value
    end
  end

  # Wraps a native age secret key string: AGE-SECRET-KEY-1... (X25519) or
  # AGE-SECRET-KEY-PQ-1... (post-quantum mlkem768x25519).
  # Compatible with the age CLI and filippo.io/age Go library.
  #
  # `#value` is the only way to get the real key string (to write it to a
  # file, say). `#to_s` and `#inspect` are redacted on purpose, so a stray
  # `"#{secret_key}"` in a log line cannot leak the key.
  struct SecretKey
    SECRET_KEY_PREFIX    = "AGE-SECRET-KEY-1"
    PQ_SECRET_KEY_PREFIX = "AGE-SECRET-KEY-PQ-1"

    getter value : String

    def initialize(@value : String)
      raise Age::Error.new("Invalid secret key format: must start with '#{SECRET_KEY_PREFIX}'") \
        unless post_quantum? || @value.starts_with?(SECRET_KEY_PREFIX)
    end

    # Compares without an early exit, so the time taken does not tell how much
    # of a guessed key was right.
    def ==(other : SecretKey) : Bool
      ConstantTime.eq(@value.to_slice, other.value.to_slice)
    end

    # True for an AGE-SECRET-KEY-PQ-1... identity.
    def post_quantum? : Bool
      @value.starts_with?(PQ_SECRET_KEY_PREFIX)
    end

    # Redacted, like `#inspect`. Use `#value` for the real key string. The
    # post-quantum prefix stays visible so the two kinds can be told apart.
    def to_s(io : IO) : Nil
      io << (post_quantum? ? "AGE-SECRET-KEY-PQ-1...[REDACTED]" : "AGE-SECRET-KEY-1...[REDACTED]")
    end

    # Redacted: the default inspect would print the key.
    def inspect(io : IO) : Nil
      io << "Age::SecretKey(<redacted>)"
    end

    # The public key matching this secret key.
    # Costs one X25519 scalar multiplication (a full ML-KEM-768 key expansion
    # for a post-quantum key), so pass a Keypair to Age.decrypt
    # when both halves are already known.
    def public_key : PublicKey
      return MLKEM768X25519Identity.new(@value).public_key if post_quantum?

      hrp, sec_bytes = Bech32.decode(@value, Bech32.encoded_length("age-secret-key-", 32))
      begin
        raise Age::Error.new("Invalid identity key HRP: #{Plugin::MessageText.fragment(hrp)}") unless hrp == "age-secret-key-"
        raise Age::Error.new("Invalid identity key length") unless sec_bytes.size == 32
        PublicKey.new(Bech32.encode("age", X25519.public_from_private(sec_bytes)))
      ensure
        # Bech32.decode hands its bytes over, so the decoded secret must not
        # outlive this call.
        Secure.zeroize(sec_bytes)
      end
    end
  end

  # Holds the post-quantum identity a Keypair builds on first use. It is a
  # class so that every by-value copy of the (struct) Keypair shares one
  # expansion of the X-Wing seed. A Mutex makes the get-or-create atomic, so
  # two fibers or threads never build two identities and never see a partial
  # one. Never printed: Keypair#inspect and #to_s do not touch it.
  private class IdentityCache
    def initialize(@identity : MLKEM768X25519Identity? = nil)
      @mutex = Mutex.new
    end

    def fetch(secret : SecretKey) : MLKEM768X25519Identity
      @mutex.synchronize do
        @identity ||= MLKEM768X25519Identity.new(secret.value)
      end
    end
  end

  struct Keypair
    getter public_key : PublicKey
    getter secret_key : SecretKey

    # Only post-quantum keypairs carry a cache (X25519 needs none), so the
    # X25519 path allocates nothing extra.
    @cache : IdentityCache?

    def initialize(@public_key : PublicKey, @secret_key : SecretKey)
      @cache = @secret_key.post_quantum? ? IdentityCache.new : nil
    end

    # Builds the pair from a secret key, deriving the public key once here so
    # that callers holding a Keypair never derive it again. For a post-quantum
    # key the identity built to derive the public key is kept, so the seed is
    # expanded once for the keypair's whole life.
    def initialize(@secret_key : SecretKey)
      if @secret_key.post_quantum?
        identity = MLKEM768X25519Identity.new(@secret_key.value)
        @public_key = identity.public_key
        @cache = IdentityCache.new(identity)
      else
        @public_key = @secret_key.public_key
        @cache = nil
      end
    end

    # The identity to decrypt with. For a post-quantum keypair it is created
    # once and shared by every copy of this Keypair, so repeated decrypts do
    # not rerun ML-KEM-768 key generation. For X25519 it is a cheap new
    # identity over the stored public key.
    def identity : Identity
      if cache = @cache
        cache.fetch(@secret_key)
      else
        X25519Identity.new(self)
      end
    end

    # Compares the keys only; the identity cache is not part of the value.
    def ==(other : Keypair) : Bool
      @public_key == other.public_key && @secret_key == other.secret_key
    end

    def hash(hasher)
      hasher = @public_key.hash(hasher)
      @secret_key.hash(hasher)
    end

    def to_s(io : IO)
      io << "Age::Keypair(" << @public_key << ')'
    end

    # The default inspect would print the secret key.
    def inspect(io : IO) : Nil
      to_s(io)
    end
  end
end
