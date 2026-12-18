require "./support/minitest_helper"

describe Age::Secure do
  describe ".zeroize" do
    it "overwrites a byte slice with zeros" do
      bytes = Bytes.new(32, 0xFF_u8)
      Age::Secure.zeroize(bytes)
      assert_equal "00" * 32, bytes.hexstring
    end

    it "overwrites several slices in one call" do
      a = Bytes.new(16, 0xAA_u8)
      b = Bytes.new(8, 0xBB_u8)
      Age::Secure.zeroize(a, b)
      assert_equal "00" * 16, a.hexstring
      assert_equal "00" * 8, b.hexstring
    end

    it "overwrites a slice of a wider element type" do
      words = Slice[0xDEAD_u32, 0xBEEF_u32, 0xCAFE_u32]
      Age::Secure.zeroize(words)
      assert_equal [0_u32, 0_u32, 0_u32], words.to_a
    end

    it "overwrites UInt64 and UInt32 slices and accepts empty ones" do
      wide = Slice[0xDEADBEEFCAFEF00D_u64, UInt64::MAX]
      narrow = Slice[0xDEADBEEF_u32, UInt32::MAX, 7_u32]
      Age::Secure.zeroize(wide)
      Age::Secure.zeroize(narrow)
      assert_equal [0_u64, 0_u64], wide.to_a
      assert_equal [0_u32, 0_u32, 0_u32], narrow.to_a
      Age::Secure.zeroize(Slice(UInt64).empty)
      Age::Secure.zeroize(Slice(UInt32).empty)
    end

    it "leaves the slice usable after wiping it" do
      bytes = Bytes.new(16, 0x42_u8)
      Age::Secure.zeroize(bytes)
      bytes[0] = 1_u8
      assert_equal 1_u8, bytes[0]
      assert_equal 0_u8, bytes[15]
    end

    it "accepts an empty slice" do
      bytes = Bytes.empty
      Age::Secure.zeroize(bytes)
      assert_equal 0, bytes.size
    end

    it "does not disturb neighbours in the same allocation" do
      backing = Bytes.new(32, 0x11_u8)
      head = backing[0, 8]
      tail = backing[8, 8]
      Age::Secure.zeroize(head)
      assert_equal "00" * 8, head.hexstring
      assert_equal "11" * 8, tail.hexstring
    end
  end
end

# Lifecycle of the helpers that hold secret data in their own buffers: what
# they wipe is theirs, and what the caller gets back survives the wipe.
describe "wipe lifecycle" do
  it "wipes a SHA-512 context's state and counters" do
    one = Age::SHA512::Context.new
    one.update("secret one".to_slice)
    two = Age::SHA512::Context.new
    two.update(("another secret " * 20).to_slice)

    one.wipe
    one.wipe
    two.wipe

    # Nothing of the absorbed input survives: contexts that hashed different
    # secrets now agree, and the value is neither a real digest nor what a
    # plain reset would give.
    wiped_one = one.final
    wiped_two = two.final
    assert_equal wiped_two.hexstring, wiped_one.hexstring
    refute_equal Age::SHA512.digest("secret one".to_slice).hexstring, wiped_one.hexstring
    refute_equal Age::SHA512.digest(Bytes.empty).hexstring, wiped_one.hexstring

    one.reset
    one.update("abc".to_slice)
    assert_equal Age::SHA512.digest("abc".to_slice).hexstring, one.final.hexstring
  end

  it "keeps one-shot hash destinations intact outside the digest" do
    data = "abc".to_slice

    dst = Bytes.new(40, 0xAA_u8)
    Age::SHA256.digest(data, dst)
    assert_equal Age::SHA256.digest(data).hexstring, dst[0, 32].hexstring
    assert_equal Bytes.new(8, 0xAA_u8).hexstring, dst[32, 8].hexstring

    dst = Bytes.new(72, 0xAA_u8)
    Age::SHA512.digest(data, dst)
    assert_equal Age::SHA512.digest(data).hexstring, dst[0, 64].hexstring
    assert_equal Bytes.new(8, 0xAA_u8).hexstring, dst[64, 8].hexstring

    dst = Bytes.new(40, 0xAA_u8)
    Age::SHA3::SHA3256.digest(data, dst)
    assert_equal Age::SHA3::SHA3256.digest(data).hexstring, dst[0, 32].hexstring
    assert_equal Bytes.new(8, 0xAA_u8).hexstring, dst[32, 8].hexstring

    # SHAKE fills exactly the destination it is given.
    dst = Bytes.new(40, 0xAA_u8)
    Age::SHA3::SHAKE256.digest(data, dst)
    assert_equal Age::SHA3::SHAKE256.digest(data, 40).hexstring, dst.hexstring
  end

  it "raises for a too-short destination and leaves it untouched" do
    dst = Bytes.new(8, 0xAA_u8)
    assert_raises(IndexError) { Age::SHA256.digest("abc".to_slice, dst) }
    assert_raises(IndexError) { Age::SHA512.digest("abc".to_slice, dst) }
    assert_raises(IndexError) { Age::SHA3::SHA3256.digest("abc".to_slice, dst) }
    assert_raises(IndexError) { Age::SHA3::SHA3512.digest("abc".to_slice, dst) }
    assert_equal Bytes.new(8, 0xAA_u8).hexstring, dst.hexstring
  end
end
