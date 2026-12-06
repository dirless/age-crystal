require "./support/minitest_helper"

describe Age::ConstantTime do
  describe ".eq" do
    it "accepts equal slices" do
      assert Age::ConstantTime.eq(Bytes[1_u8, 2_u8, 3_u8], Bytes[1_u8, 2_u8, 3_u8])
      assert Age::ConstantTime.eq(Bytes.empty, Bytes.empty)
      assert Age::ConstantTime.eq(Bytes.new(32, 0x5A_u8), Bytes.new(32, 0x5A_u8))
    end

    it "rejects slices that differ in length" do
      refute Age::ConstantTime.eq(Bytes[1_u8, 2_u8, 3_u8], Bytes[1_u8, 2_u8])
      refute Age::ConstantTime.eq(Bytes.empty, Bytes[0_u8])
    end

    it "rejects a difference in the first byte" do
      refute Age::ConstantTime.eq(Bytes[0_u8, 2_u8, 3_u8], Bytes[1_u8, 2_u8, 3_u8])
    end

    it "rejects a difference in the last byte" do
      refute Age::ConstantTime.eq(Bytes[1_u8, 2_u8, 3_u8], Bytes[1_u8, 2_u8, 4_u8])
    end

    it "rejects slices of the right length with many differences" do
      a = Bytes.new(32, 0x00_u8)
      b = Bytes.new(32, 0xFF_u8)
      refute Age::ConstantTime.eq(a, b)
    end

    it "does not modify its arguments" do
      a = Bytes.new(16, 0x0F_u8)
      b = Bytes.new(16, 0x0F_u8)
      Age::ConstantTime.eq(a, b)
      assert_equal "0f" * 16, a.hexstring
      assert_equal "0f" * 16, b.hexstring
    end
  end
end
