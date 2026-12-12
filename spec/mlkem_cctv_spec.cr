require "./support/minitest_helper"
require "../src/age/mlkem"
require "../src/age/sha3"

# C2SP CCTV ML-KEM-768 vectors, https://github.com/C2SP/CCTV/tree/main/ML-KEM
# (commit b88c4b206254ac543df240097e0f1fcc6a664821, released under CC0 1.0).
#
# Categories pinned from the published files:
#   * unlucky sample: an encapsulation key whose rho makes SampleNTT need more
#     than 575 XOF bytes.
#   * strcmp: a ciphertext whose rejection compare must not stop at a zero byte.
#   * modulus: encapsulation keys with a coefficient in q..4095, which
#     ML-KEM.Encaps must reject.
#
# Not here: CCTV's own accumulated hashes and the keygen half of the unlucky
# vector. CCTV generated them against the FIPS 203 draft, whose K-PKE.KeyGen
# derives (rho, sigma) = G(d) where the final standard (and this shard) uses
# G(d || k). The accumulated check below uses Go's final-FIPS-203 variant
# instead (see its comment).

# Parse a CCTV "name = hex" file into a name => bytes map.
def cctv_fields(name : String) : Hash(String, Bytes)
  fields = {} of String => Bytes
  File.read(File.join(__DIR__, "testdata", name)).each_line do |line|
    key, sep, value = line.partition(" = ")
    fields[key] = value.strip.hexbytes unless sep.empty?
  end
  fields
end

def cctv_modulus_lines : Array(String)
  File.read(File.join(__DIR__, "testdata", "mlkem768_modulus.txt")).lines
end

def cctv_modulus_base : Bytes
  cctv_modulus_lines.first.hexbytes
end

def cctv_modulus_edits : Array({Int32, Int32})
  cctv_modulus_lines[1..].map do |line|
    a, b = line.split(' ')
    {a.to_i, b.to_i}
  end
end

describe "C2SP CCTV ML-KEM-768" do
  describe "deterministic RNG" do
    it "starts the CCTV stream with the published bytes" do
      stream = Age::SHA3::SHAKE128::Context.new
      assert_equal "7f9c2ba4e88f827d616045507605853e", stream.squeeze(16).hexstring
    end
  end

  describe "unlucky SampleNTT vector" do
    it "pins encapsulation and decapsulation exactly" do
      v = cctv_fields("mlkem768_unlucky.txt")
      ct, k = Age::MLKEM768.encapsulate(v["ek"], v["m"])
      assert_equal v["c"].hexstring, ct.hexstring
      assert_equal v["K"].hexstring, k.hexstring
      assert_equal v["K"].hexstring, Age::MLKEM768.decapsulate(v["dk"], ct).hexstring
    end
  end

  describe "strcmp vector" do
    it "decapsulates to the published secret and not the implicit-rejection key" do
      v = cctv_fields("mlkem768_strcmp.txt")
      assert_equal v["K"].hexstring, Age::MLKEM768.decapsulate(v["dk"], v["c"]).hexstring
    end
  end

  describe "modulus check" do
    # The testdata file is a lossless compaction of CCTV's modulus/ML-KEM-768.txt.gz:
    # line 1 is a valid encapsulation key, every later line is "index value",
    # meaning that key with coefficient `index` (0..767) replaced by `value`
    # (3329..4095), in the published order of the 780 vectors.
    it "accepts the unmodified base key" do
      ct, _k = Age::MLKEM768.encapsulate(cctv_modulus_base, Bytes.new(32))
      assert_equal Age::MLKEM768::CIPHERTEXT_SIZE, ct.size
    end

    it "covers 780 vectors across every position and every value" do
      edits = cctv_modulus_edits
      assert_equal 780, edits.size
      assert_equal (0...768).to_a, edits.map(&.[0]).uniq!.sort!
      assert_equal (3329..4095).to_a, edits.map(&.[1]).uniq!.sort!
    end

    it "rejects every key with one unreduced coefficient" do
      cctv_modulus_edits.each do |(index, value)|
        key = cctv_modulus_base.dup
        # Coefficients pack in pairs into 3 bytes: even = low 12 bits.
        off = index // 2 * 3
        pair = key[off].to_u32 | (key[off + 1].to_u32 << 8) | (key[off + 2].to_u32 << 16)
        pair = index.even? ? (pair & 0xfff000_u32) | value.to_u32 : (pair & 0xfff_u32) | (value.to_u32 << 12)
        key[off] = pair.to_u8!
        key[off + 1] = (pair >> 8).to_u8!
        key[off + 2] = (pair >> 16).to_u8!
        assert_raises(Age::Error) { Age::MLKEM768.encapsulate(key, Bytes.new(32)) }
      end
    end
  end
end

# Accumulated vectors for final FIPS 203, from Go's crypto/mlkem TestAccumulated
# (src/crypto/mlkem/mlkem_test.go): a SHAKE128 stream with empty input supplies
# each 64-byte d || z seed, 32-byte message and 1088-byte random ciphertext; a
# second SHAKE128 absorbs ek, ct, K, and the implicit-rejection K for the random
# ciphertext. Go's dk is a seed, so the expanded dk is not absorbed, unlike CCTV.
def mlkem_accumulated(count : Int32) : String
  rng = Age::SHA3::SHAKE128::Context.new
  acc = Age::SHA3::SHAKE128::Context.new
  seed = Bytes.new(Age::MLKEM768::SEED_SIZE)
  message = Bytes.new(32)
  random_ct = Bytes.new(Age::MLKEM768::CIPHERTEXT_SIZE)
  count.times do
    rng.squeeze(seed)
    ek, dk = Age::MLKEM768.generate(seed)
    acc.update(ek)
    rng.squeeze(message)
    ct, k = Age::MLKEM768.encapsulate(ek, message)
    acc.update(ct)
    acc.update(k)
    raise "decapsulation mismatch" unless Age::MLKEM768.decapsulate(dk, ct) == k
    rng.squeeze(random_ct)
    acc.update(Age::MLKEM768.decapsulate(dk, random_ct))
  end
  acc.squeeze(32).hexstring
end

describe "ML-KEM-768 accumulated vectors (Go, final FIPS 203)" do
  it "matches the 100-test hash" do
    assert_equal "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415", mlkem_accumulated(100)
  end

  it "matches the 10,000-test hash" do
    skip "set AGE_SLOW_TESTS=1" unless ENV["AGE_SLOW_TESTS"]?
    assert_equal "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc", mlkem_accumulated(10_000)
  end
  # About 18 minutes in a release build, so it has its own switch instead of
  # AGE_SLOW_TESTS. .github/workflows/mlkem-million.yml runs it weekly.
  it "matches the 1,000,000-test hash" do
    skip "set AGE_MLKEM_MILLION=1" unless ENV["AGE_MLKEM_MILLION"]?
    assert_equal "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0", mlkem_accumulated(1_000_000)
  end
end
