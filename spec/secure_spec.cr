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
