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
  struct SecretKey
    SECRET_KEY_PREFIX    = "AGE-SECRET-KEY-1"
    PQ_SECRET_KEY_PREFIX = "AGE-SECRET-KEY-PQ-1"

    getter value : String

    def initialize(@value : String)
      raise Age::Error.new("Invalid secret key format: must start with '#{SECRET_KEY_PREFIX}'") \
        unless post_quantum? || @value.starts_with?(SECRET_KEY_PREFIX)
    end

    # True for an AGE-SECRET-KEY-PQ-1... identity.
    def post_quantum? : Bool
      @value.starts_with?(PQ_SECRET_KEY_PREFIX)
    end

    def to_s(io : IO)
      io << @value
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

      _, sec_bytes = Bech32.decode(@value)
      raise Age::Error.new("Invalid identity key length") unless sec_bytes.size == 32
      PublicKey.new(Bech32.encode("age", X25519.public_from_private(sec_bytes)))
    end
  end

  struct Keypair
    getter public_key : PublicKey
    getter secret_key : SecretKey

    def initialize(@public_key : PublicKey, @secret_key : SecretKey)
    end

    # Builds the pair from a secret key, deriving the public key once here so
    # that callers holding a Keypair never derive it again.
    def initialize(@secret_key : SecretKey)
      @public_key = @secret_key.public_key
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
