require "./support/minitest_helper"
require "./support/allocation_failure"

describe Age::HKDF do
  describe "allocation failures" do
    it "wipes the PRK when the HMAC context allocation fails" do
      ikm = Bytes.new(22, 0x0b_u8)
      salt = Bytes.new(16, 0x01_u8)
      expected_prk = Age::HMAC.digest(salt, ikm)
      begin
        AllocationFailure.expect_failure(skip: 5) do
          Age::HKDF.sha256(ikm, salt, Bytes.empty, 32)
        end

        recorded = AllocationFailure.recorded
        prk_index : Int32? = nil
        recorded.each_with_index do |allocation, index|
          next unless allocation.size == expected_prk.size
          prk_index = index if AllocationFailure.snapshot_of(index) == expected_prk
        end
        prk_index = prk_index.not_nil!("the injected failure must happen after the PRK is derived")
        assert_equal Bytes.new(expected_prk.size), AllocationFailure.live_bytes(prk_index)
      ensure
        AllocationFailure.disarm
        Age::Secure.zeroize(expected_prk)
      end
    end

    it "does not derive the PRK before the long-info expansion buffer is allocated" do
      ikm = Bytes.new(22, 0x0b_u8)
      salt = Bytes.new(16, 0x01_u8)
      info = Bytes.new(100) { |i| (i + 1).to_u8 }
      expected_prk = Age::HMAC.digest(salt, ikm)
      storage_size = Age::SHA256::DIGEST_SIZE + info.size + 1
      begin
        AllocationFailure.expect_failure(size: storage_size) do
          Age::HKDF.sha256(ikm, salt, info, 32)
        end

        recorded = AllocationFailure.recorded
        recorded.each_index do |index|
          next unless recorded[index].size == expected_prk.size
          refute_equal expected_prk, AllocationFailure.snapshot_of(index)
          refute_equal expected_prk, AllocationFailure.live_bytes(index)
        end
      ensure
        AllocationFailure.disarm
        Age::Secure.zeroize(expected_prk)
      end
    end
  end
end
