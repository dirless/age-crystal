# Pure Crystal HKDF-SHA-256 (RFC 5869).
#
# Expand writes every T(i) input into one reused buffer and writes the key
# material straight into a `Bytes` of exactly the requested length, so no
# intermediate concatenation of the full output is built.

module Age
  module HKDF
    MAX_EXPAND_BLOCKS = 255

    # HashLen zero bytes, the RFC 5869 section 2.2 stand-in for an absent salt.
    # Shared by every call, so it is read-only: one stray write would change
    # every later key derivation in the process.
    ZERO_SALT = Bytes.new(Age::SHA256::DIGEST_SIZE, read_only: true)

    # T(i-1) || info || counter fits this stack buffer whenever info is at most
    # HashLen bytes long.
    EXPAND_BUFFER_SIZE = Age::SHA256::DIGEST_SIZE * 2 + 1

    def self.sha256(ikm : Bytes, salt : Bytes, info : Bytes, length : Int32) : Bytes
      raise ArgumentError.new("length must not be negative") if length < 0
      if length > MAX_EXPAND_BLOCKS * SHA256::DIGEST_SIZE
        raise ArgumentError.new("length exceeds 255 * HashLen bytes")
      end

      output = Bytes.new(length)
      return output if length == 0

      key = salt.empty? ? ZERO_SALT : salt

      # Expand: T(i) = HMAC(PRK, T(i-1) || info || i), with T(0) empty. The
      # T(i-1) prefix, the info string and the counter share one buffer that is
      # reused by every block; the digest of the block just produced overwrites
      # the T(i-1) slot for the next round.
      #
      # An info string up to HashLen long fits the stack buffer every call
      # already carries; a longer one falls back to an exactly sized heap
      # buffer. Either way `buffer` spans only the bytes this loop writes.
      #
      # The PRK, the T(i-1) buffer and the block digest are all derived from
      # the secret, so the ensure below wipes them and the HMAC context. The
      # returned `output` is the caller's and is never wiped here.
      stack = uninitialized StaticArray(UInt8, EXPAND_BUFFER_SIZE)
      # Each block digest goes into a stack buffer first: its last part is
      # copied to the output (truncated when `length` is not a multiple of
      # HashLen) and the whole of it becomes T(i-1) for the next block.
      digest = uninitialized StaticArray(UInt8, SHA256::DIGEST_SIZE)
      storage = info.size <= SHA256::DIGEST_SIZE ? stack.to_slice : Bytes.new(SHA256::DIGEST_SIZE + info.size + 1)
      # The PRK is derived inside the protected region and the context is
      # allocated there too, so an allocation failure at any point after the
      # derivation still reaches the ensure and wipes the PRK.
      prk : Bytes?
      hmac : HMAC::Context?
      begin
        # Extract: PRK = HMAC-SHA256(salt, IKM). Per RFC 5869 section 2.2, a
        # salt that is not provided is HashLen zero bytes, which is what the
        # age header MAC asks for by passing `Bytes.new(0)`.
        prk = HMAC.digest(key, ikm)
        # One context for every block: the PRK is expanded once and then the
        # inner and outer padding states are reset per block, so nothing is
        # allocated per block.
        hmac = HMAC::Context.new(prk)
        buffer = storage[0, SHA256::DIGEST_SIZE + info.size + 1]
        info.copy_to(buffer + SHA256::DIGEST_SIZE)
        counter_offset = SHA256::DIGEST_SIZE + info.size

        # The first block hashes only info || 1, so it starts past the empty T(0)
        # slot instead of hashing 32 zero bytes; later blocks prepend the previous
        # digest there.
        offset = SHA256::DIGEST_SIZE
        block = digest.to_slice

        written = 0
        counter = 0_u8
        while written < length
          counter &+= 1_u8
          buffer[counter_offset] = counter

          hmac.reset
          hmac.update(buffer + offset)
          hmac.final(block)

          take = Math.min(SHA256::DIGEST_SIZE, length - written)
          block[0, take].copy_to(output + written)
          block.copy_to(buffer)
          offset = 0
          written += take
        end

        output
      ensure
        hmac.try &.wipe
        Secure.zeroize(prk, storage, digest.to_slice)
      end
    end
  end
end
