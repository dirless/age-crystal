require "./support/minitest_helper"
require "../src/age/sha3"

# FIPS 202 vectors for SHA3-256, SHA3-512, SHAKE128 and SHAKE256. The digest
# bytes are the published FIPS 202 example values (the empty message and "abc"
# are NIST's worked examples); the block-boundary and multi-block-output cases
# were cross-checked against Python hashlib (hashlib.sha3_256,
# hashlib.sha3_512, hashlib.shake_128, hashlib.shake_256) and are pinned here
# as literals.
describe Age::SHA3 do
  describe "SHA3-256" do
    it "hashes the empty message" do
      assert_equal "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        Age::SHA3::SHA3256.digest(Bytes.new(0)).hexstring
    end

    it "hashes abc" do
      assert_equal "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        Age::SHA3::SHA3256.digest("abc".to_slice).hexstring
    end

    it "hashes a message that exactly fills one rate block" do
      # Rate is 136 bytes: one absorption, then a fresh padding-only block.
      assert_equal "2d93d1f07f6df340ab11b29dd361bb9f05797dee18470724c969d8eaed62027e",
        Age::SHA3::SHA3256.digest(Bytes.new(136, 0x79_u8)).hexstring
    end

    it "hashes a message that spans two rate blocks" do
      assert_equal "cce34485baf2bf2aca99b94833892a4f52896d3d153f7b840cc4f9fe695f1387",
        Age::SHA3::SHA3256.digest(Bytes.new(200, 0x61_u8)).hexstring
    end

    it "hashes a message that spans seven rate blocks" do
      # 1000 bytes leave 48 bytes in the final block, so the padding has to
      # clear the stale bytes the previous block left behind.
      data = Bytes.new(1_000) { |i| ((i * 37 + 11) % 256).to_u8! }
      assert_equal "eb1fd0b44c01e5ed7d60ce15b72cc66ba960c5dde7aacdb269d3876107bdc801",
        Age::SHA3::SHA3256.digest(data).hexstring
    end

    it "hashes all 256 byte values" do
      assert_equal "9b04c091da96b997afb8f2585d608aebe9c4a904f7d52c8f28c7e4d2dd9fba5f",
        Age::SHA3::SHA3256.digest(Bytes.new(256, &.to_u8!)).hexstring
    end

    it "matches a one-shot digest when fed in uneven pieces" do
      data = Bytes.new(1_000) { |i| ((i * 7) % 256).to_u8! }
      context = Age::SHA3::SHA3256::Context.new
      offset = 0
      while offset < data.size
        take = Math.min(offset % 13 + 1, data.size - offset)
        context.update(data[offset, take])
        offset += take
      end
      assert_equal Age::SHA3::SHA3256.digest(data).hexstring, context.final.hexstring
    end

    it "matches a one-shot digest when fed one byte at a time" do
      data = Bytes.new(300) { |i| ((i * 11) % 256).to_u8! }
      context = Age::SHA3::SHA3256::Context.new
      data.each { |byte| context.update(byte) }
      assert_equal Age::SHA3::SHA3256.digest(data).hexstring, context.final.hexstring
    end

    it "writes the digest into a caller supplied buffer" do
      buffer = Bytes.new(32)
      Age::SHA3::SHA3256.digest("abc".to_slice, buffer)
      assert_equal "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", buffer.hexstring
    end

    it "rejects a short output buffer" do
      assert_raises(IndexError) do
        Age::SHA3::SHA3256::Context.new.final(Bytes.new(31))
      end
    end

    it "rejects input after finalization" do
      context = Age::SHA3::SHA3256::Context.new
      context.final
      assert_raises(ArgumentError) { context.update(0x61_u8) }
    end

    it "can be reused after reset" do
      context = Age::SHA3::SHA3256::Context.new
      context.update("abc".to_slice)
      first = context.final.hexstring
      context.reset
      context.update("abc".to_slice)
      assert_equal first, context.final.hexstring
    end
  end

  describe "SHA3-512" do
    it "hashes the empty message" do
      assert_equal "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6" \
                   "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        Age::SHA3::SHA3512.digest(Bytes.new(0)).hexstring
    end

    it "hashes abc" do
      assert_equal "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e" \
                   "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        Age::SHA3::SHA3512.digest("abc".to_slice).hexstring
    end

    it "hashes a message that exactly fills one rate block" do
      # Rate is 72 bytes for SHA3-512: one absorption, then a padding-only
      # block whose first byte is 0x06 and last byte 0x86.
      assert_equal "a8ae722a78e10cbbc413886c02eb5b369a03f6560084aff566bd597bb7ad8c1c" \
                   "cd86e81296852359bf2faddb5153c0a7445722987875e74287adac21adebe952",
        Age::SHA3::SHA3512.digest(Bytes.new(72, 0x61_u8)).hexstring
    end

    it "matches a one-shot digest when fed one byte at a time" do
      data = Bytes.new(150) { |i| ((i * 5) % 256).to_u8! }
      context = Age::SHA3::SHA3512::Context.new
      data.each { |byte| context.update(byte) }
      assert_equal Age::SHA3::SHA3512.digest(data).hexstring, context.final.hexstring
    end
  end

  describe "SHAKE128" do
    it "produces 32 bytes for the empty message" do
      assert_equal "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        Age::SHA3::SHAKE128.digest(Bytes.new(0), 32).hexstring
    end

    it "produces 32 bytes for abc" do
      assert_equal "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        Age::SHA3::SHAKE128.digest("abc".to_slice, 32).hexstring
    end

    it "produces output past one rate block" do
      # Rate is 168 bytes: a 32-byte request still exercises the block
      # boundary coming from the input side.
      assert_equal "c22e11586c22b713bde373fce93314d76829de2c21d940a28eb659b8dec953a2",
        Age::SHA3::SHAKE128.digest(Bytes.new(168, 0x61_u8), 32).hexstring
    end

    it "continues the output stream across several squeeze calls" do
      data = "abc".to_slice
      one_shot = Age::SHA3::SHAKE128.digest(data, 400)
      context = Age::SHA3::SHAKE128::Context.new
      context.update(data)
      split = Bytes.new(400)
      context.squeeze(split[0, 7])
      context.squeeze(split[7, 386])
      context.squeeze(split[393, 7])
      assert_equal one_shot.hexstring, split.hexstring
    end
  end

  describe "finalization" do
    it "raises on a second final for SHA3-256" do
      context = Age::SHA3::SHA3256::Context.new
      context.update("abc".to_slice)
      first = context.final
      assert_raises(ArgumentError) { context.final }
      context.reset
      context.update("abc".to_slice)
      assert_equal first.hexstring, context.final.hexstring
    end

    it "raises on a second final for SHA3-512" do
      context = Age::SHA3::SHA3512::Context.new
      context.final
      assert_raises(ArgumentError) { context.final(Bytes.new(64)) }
    end

    it "keeps streaming SHAKE256 squeezes working in pieces" do
      context = Age::SHA3::SHAKE256::Context.new
      context.update("abc".to_slice)
      pieces = IO::Memory.new
      [1, 7, 136, 100, 56].each { |n| pieces.write(context.squeeze(n)) }
      assert_equal Age::SHA3::SHAKE256.digest("abc".to_slice, 300).hexstring, pieces.to_slice.hexstring
    end

    it "wipe returns a context to its initial state" do
      context = Age::SHA3::SHAKE256::Context.new
      context.update("secret".to_slice)
      context.squeeze(8)
      context.wipe
      context.update("abc".to_slice)
      assert_equal Age::SHA3::SHAKE256.digest("abc".to_slice, 32).hexstring, context.squeeze(32).hexstring
    end
  end

  describe "SHAKE256" do
    it "produces 64 bytes for the empty message" do
      assert_equal "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f" \
                   "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        Age::SHA3::SHAKE256.digest(Bytes.new(0), 64).hexstring
    end

    it "produces 64 bytes for abc" do
      assert_equal "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739" \
                   "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        Age::SHA3::SHAKE256.digest("abc".to_slice, 64).hexstring
    end

    it "produces arbitrary length output" do
      # 300 bytes span more than two 136-byte output blocks, so this pins the
      # squeeze loop as well as the first block.
      assert_equal "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739" \
                   "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4" \
                   "1385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78" \
                   "dbcddbd912993f0913f164fb2ce95131a2d09a3e6d51cbfc622720d7a75c6334" \
                   "e8a2d7ec71a7cc29cf0ea610eeff1a588290a53000faa79932becec0bd3cd0b3" \
                   "3a7e5d397fed1ada9442b99903f4dcfd8559ed3950faf40fe6f3b5d710ed3b67" \
                   "7513771af6bfe11934817e8762d9896ba579d88d84ba7aa3cdc7055f6796f195" \
                   "bd9ae788f2f5bb96100d6bbaff7fbc6eea24d4449a2477d172a5507dcc931412" \
                   "fc346b1bb39b878330e026b12ddf384af3334560ea1d363966caa7d8ddcbec7d" \
                   "a52b42215c11d5f8ee57f341",
        Age::SHA3::SHAKE256.digest("abc".to_slice, 300).hexstring
    end

    it "writes output into a caller supplied buffer" do
      buffer = Bytes.new(64)
      Age::SHA3::SHAKE256.digest("abc".to_slice, buffer)
      assert_equal Age::SHA3::SHAKE256.digest("abc".to_slice, 64).hexstring, buffer.hexstring
    end

    it "produces no bytes for a zero-length request" do
      assert_equal 0, Age::SHA3::SHAKE256.digest("abc".to_slice, 0).size
    end
  end
end
