require "./support/minitest_helper"
require "./support/allocation_failure"

describe Age::Stream do
  FILE_KEY = Bytes.new(16, 0x42_u8)

  describe ".encrypt / .decrypt" do
    it "round-trips payloads across the chunk boundaries" do
      [0, 1, 63_999, 64 * 1024 - 1, 64 * 1024, 64 * 1024 + 1, 128 * 1024, 128 * 1024 + 1].each do |size|
        plaintext = Bytes.new(size) { |i| (i * 7).to_u8! }
        sealed = Age::Stream.encrypt(FILE_KEY, plaintext)
        assert_equal size, Age::Stream.decrypt(FILE_KEY, sealed).size
        assert_equal plaintext.hexstring, Age::Stream.decrypt(FILE_KEY, sealed).hexstring
      end
    end

    it "produces 16 nonce bytes plus a tagged chunk per 64 KiB" do
      assert_equal 16 + 16, Age::Stream.encrypt(FILE_KEY, Bytes.empty).size
      assert_equal 16 + 16 + 1, Age::Stream.encrypt(FILE_KEY, Bytes.new(1)).size
      assert_equal 16 + 16 + 64 * 1024, Age::Stream.encrypt(FILE_KEY, Bytes.new(64 * 1024)).size
      assert_equal 16 + (16 + 64 * 1024) + (16 + 1), Age::Stream.encrypt(FILE_KEY, Bytes.new(64 * 1024 + 1)).size
    end

    it "uses a fresh nonce per call" do
      a = Age::Stream.encrypt(FILE_KEY, "same".to_slice)
      b = Age::Stream.encrypt(FILE_KEY, "same".to_slice)
      refute_equal a[0, 16].hexstring, b[0, 16].hexstring
    end

    it "rejects a truncated final chunk" do
      sealed = Age::Stream.encrypt(FILE_KEY, Bytes.new(100))
      assert_raises(Age::Error) { Age::Stream.decrypt(FILE_KEY, sealed[0, sealed.size - 1]) }
    end

    it "rejects bytes appended after the final chunk" do
      sealed = Age::Stream.encrypt(FILE_KEY, "payload".to_slice)
      extended = Bytes.new(sealed.size + 1)
      sealed.copy_to(extended)
      extended[sealed.size] = 0x00_u8

      assert_raises(Age::Error) { Age::Stream.decrypt(FILE_KEY, extended) }
    end

    it "reports the sealed size the encryptor allocates" do
      assert_equal 32, Age::Stream.sealed_size(0)
      assert_equal 33, Age::Stream.sealed_size(1)
      assert_equal 16 + 16 + 64 * 1024, Age::Stream.sealed_size(64 * 1024)
      assert_equal 16 + 2 * 16 + 64 * 1024 + 1, Age::Stream.sealed_size(64 * 1024 + 1)
    end

    it "computes the sealed size in Int64 near the 2 GiB boundary" do
      size = 2_147_483_647_i64
      chunks = (size - 1) // (64 * 1024) + 1
      assert_equal 16_i64 + chunks * 16 + size, Age::Stream.sealed_size(size)
      assert_equal 16_i64 + chunks * 16 + size, Age::Stream.sealed_size(Int32::MAX)
      assert Age::Stream.sealed_size(Int32::MAX) > Int32::MAX
    end

    it "bounds buffer capacity at Int32::MAX" do
      assert_equal Int32::MAX, Age.buffer_capacity(Int32::MAX.to_i64)
      assert_raises(Age::Error) { Age.buffer_capacity(Int32::MAX.to_i64 + 1) }
      assert_raises(Age::Error) { Age.buffer_capacity(Age::Stream.sealed_size(Int32::MAX)) }
    end

    it "rejects a corrupted chunk" do
      sealed = Age::Stream.encrypt(FILE_KEY, Bytes.new(200_000))
      corrupted = sealed.dup
      corrupted[100_000] = corrupted[100_000] ^ 0x01_u8
      error = assert_raises(Age::Error) { Age::Stream.decrypt(FILE_KEY, corrupted) }
      assert_equal "Decryption failed: stream authentication error", error.message
    end

    it "rejects ciphertext shorter than the nonce" do
      assert_raises(Age::Error) { Age::Stream.decrypt(FILE_KEY, Bytes.new(15)) }
    end
  end

  describe "short reads" do
    it "round-trips when the source returns a few bytes per read" do
      plaintext = Bytes.new(200_000) { |i| (i * 13).to_u8! }
      sealed = IO::Memory.new
      Age::Stream.encrypt(FILE_KEY, TrickleIO.new(IO::Memory.new(plaintext), 7), sealed)

      recovered = IO::Memory.new
      Age::Stream.decrypt(FILE_KEY, TrickleIO.new(IO::Memory.new(sealed.to_slice), 3), recovered)
      assert_equal plaintext.hexstring, recovered.to_slice.hexstring
    end
  end

  describe "allocation failures" do
    it "allocates encrypt buffers before deriving the stream key" do
      sizes = [
        Age::Stream::CHUNK_SIZE + 1,
        Age::Stream::SEALED_CHUNK_SIZE,
        12,
      ]
      sizes.each do |target_size|
        input = IO::Memory.new("payload")
        output = IO::Memory.new
        AllocationFailure.expect_failure(size: target_size) do
          Age::Stream.encrypt(FILE_KEY, input, output)
        end

        recorded = AllocationFailure.recorded
        refute recorded.any? { |allocation| allocation.size == 32 },
          "stream key was derived before allocating the buffer of size #{target_size}"
      end
    end

    it "allocates decrypt buffers before deriving the stream key" do
      sealed = Age::Stream.encrypt(FILE_KEY, "payload".to_slice)
      expected_key = Age::HKDF.sha256(FILE_KEY, sealed[0, 16], "payload".to_slice, 32)
      sizes = [
        Age::Stream::SEALED_CHUNK_SIZE + 1,
        Age::Stream::CHUNK_SIZE,
        12,
      ]
      begin
        sizes.each do |target_size|
          input = IO::Memory.new(sealed)
          output = IO::Memory.new
          AllocationFailure.expect_failure(size: target_size) do
            Age::Stream.decrypt(FILE_KEY, input, output)
          end

          recorded = AllocationFailure.recorded
          recorded.each_index do |index|
            next unless recorded[index].size == expected_key.size
            refute_equal expected_key, AllocationFailure.snapshot_of(index)
            refute_equal expected_key, AllocationFailure.live_bytes(index)
          end
        end
      ensure
        AllocationFailure.disarm
        Age::Secure.zeroize(expected_key)
      end
    end
  end
end

# Returns at most max bytes per read, the way a socket or pipe behaves.
private class TrickleIO < IO
  def initialize(@inner : IO, @max : Int32)
  end

  def read(slice : Bytes) : Int32
    return 0 if slice.empty?
    @inner.read(slice[0, {slice.size, @max}.min])
  end

  def write(slice : Bytes) : Nil
    @inner.write(slice)
  end
end
