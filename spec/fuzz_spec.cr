require "./support/minitest_helper"

# Randomized robustness corpus for the public decrypt path.
#
# Every hostile file has to be rejected with Age::Error. An IndexError,
# NilAssertionError, OverflowError or InvalidByteSequenceError escaping instead is
# a parser bug the caller has no way to handle, so it counts as a failure here.
#
# The seed is fixed and each test's keypair is derived from it, so the mutation
# stream is identical on every run. A failure message names the test, the
# iteration and the mutation kind. Replay is exact for the random-file tests
# (the input depends only on the seed and the iteration). For the mutated
# ciphertext test the mutation positions replay, but Age.encrypt draws its file
# key, nonce and ephemeral key from Random::Secure, so the base ciphertext (and
# the printed head of the failing file) differs between runs; the mutation kind
# and iteration tell you what to apply to a fresh ciphertext. Raise the corpus
# size with AGE_FUZZ_ITERATIONS, for example AGE_FUZZ_ITERATIONS=20000.

private FUZZ_SEED       = 0x6167655f66757a7a_u64 # "age_fuzz"
private FUZZ_ITERATIONS = (ENV["AGE_FUZZ_ITERATIONS"]? || "400").to_i
private FUZZ_MAGIC      = "age-encryption.org/v1\n"

# A keypair that depends only on the seed and a per-test salt.
private def fuzz_keypair(salt : UInt64) : Age::Keypair
  rng = Random.new(FUZZ_SEED ^ salt)
  secret = Bytes.new(32) { rng.rand(256).to_u8! }
  Age.keypair_from_secret(Age::Bech32.encode("age-secret-key-", secret).upcase)
end

private def fuzz_bytes(rng : Random, max_size : Int32) : Bytes
  Bytes.new(rng.rand(max_size + 1)) { rng.rand(256).to_u8! }
end

# Random bytes behind a correct magic line, with occasional stanza-shaped and
# footer-shaped lines so the corpus reaches the stanza parser instead of only the
# header scan.
private def fuzz_after_magic(rng : Random) : Bytes
  String.build do |io|
    io << FUZZ_MAGIC
    rng.rand(6).times do
      io << fuzz_line_prefix(rng) << String.new(fuzz_bytes(rng, 60)) << '\n'
    end
    io << "--- " << String.new(fuzz_bytes(rng, 60)) << '\n' if rng.rand(2) == 0
    io << String.new(fuzz_bytes(rng, 400))
  end.to_slice
end

# A line that looks like a stanza, a bare arrow, or nothing at all.
private def fuzz_line_prefix(rng : Random) : String
  case rng.rand(4)
  when 0
    "-> X25519 "
  when 1
    "-> "
  else
    ""
  end
end

private def fuzz_bit_flips(rng : Random, data : Bytes) : Bytes
  mutated = data.dup
  return mutated if mutated.empty?
  (1 + rng.rand(4)).times do
    mutated[rng.rand(mutated.size)] ^= 1_u8 << rng.rand(8)
  end
  mutated
end

private def fuzz_truncate(rng : Random, data : Bytes) : Bytes
  data[0, rng.rand(data.size + 1)]
end

# Drop, duplicate or inject a line: what a mangled copy of a real file looks like.
private def fuzz_line_edit(rng : Random, data : Bytes) : Bytes
  lines = String.new(data).lines(chomp: false)
  return data.dup if lines.empty?
  index = rng.rand(lines.size)
  case rng.rand(3)
  when 0
    lines.delete_at(index)
  when 1
    lines.insert(index, lines[index])
  else
    lines.insert(index, "-> X25519 AAAA\n")
  end
  lines.join.to_slice
end

# Byte runs that are not valid UTF-8, wherever a parser might assume text.
private def fuzz_non_utf8(rng : Random, data : Bytes) : Bytes
  mutated = data.dup
  return mutated if mutated.empty?
  start = rng.rand(mutated.size)
  length = {1 + rng.rand(64), mutated.size - start}.min
  length.times { |i| mutated[start + i] = rng.rand(2) == 0 ? 0xff_u8 : 0xfe_u8 }
  mutated
end

# One base64 line far past any real stanza body.
private def fuzz_oversized_stanza(rng : Random) : Bytes
  body_size = 48 * (1 + rng.rand(2_000))
  String.build do |io|
    io << FUZZ_MAGIC
    io << "-> X25519 " << "A" * (1 + rng.rand(64)) << '\n'
    io << "A" * body_size << '\n'
    io << "--- " << "A" * 43 << '\n'
  end.to_slice
end

describe "Age.decrypt hostile input" do
  # Fails the current test unless the file is rejected as an Age::Error.
  def expect_rejection(file : Bytes, keypair : Age::Keypair, context : String) : Nil
    begin
      Age.decrypt(file, keypair)
    rescue Age::Error
      return
    rescue error
      raise RuntimeError.new("decrypt leaked #{error.class} (#{context}) on #{file[0, 96].hexstring}: #{error.message}", error)
    end
    raise RuntimeError.new("decrypt accepted hostile input (#{context}): #{file[0, 96].hexstring}")
  end

  it "rejects uniformly random files with Age::Error only" do
    keypair = fuzz_keypair(0_u64)
    rng = Random.new(FUZZ_SEED)
    FUZZ_ITERATIONS.times do |iteration|
      expect_rejection(fuzz_bytes(rng, 512), keypair, "random bytes, iteration #{iteration}")
    end
  end

  it "rejects random bytes behind a valid magic line" do
    keypair = fuzz_keypair(1_u64)
    rng = Random.new(FUZZ_SEED + 1)
    FUZZ_ITERATIONS.times do |iteration|
      expect_rejection(fuzz_after_magic(rng), keypair, "after magic, iteration #{iteration}")
    end
  end

  it "rejects mutated genuine ciphertext" do
    keypair = fuzz_keypair(2_u64)
    rng = Random.new(FUZZ_SEED + 2)
    sealed = Age.encrypt(Bytes.new(200_000) { |i| (i * 31).to_u8! }, keypair.public_key)

    FUZZ_ITERATIONS.times do |iteration|
      kind = rng.rand(4)
      file, name = case kind
                   when 0
                     {fuzz_bit_flips(rng, sealed), "bit flips"}
                   when 1
                     {fuzz_truncate(rng, sealed), "truncate"}
                   when 2
                     {fuzz_line_edit(rng, sealed), "line edit"}
                   else
                     {fuzz_non_utf8(rng, sealed), "non-UTF-8 run"}
                   end
      # A mutation can leave the file unchanged (a 0xff/0xfe run over bytes that
      # already hold it, a full-length truncation, the same bit flipped twice),
      # and an unchanged file must decrypt. Only a real change has to be rejected.
      next if file == sealed
      expect_rejection(file, keypair, "mutated ciphertext, iteration #{iteration}, #{name}, size #{file.size}")
    end
  end

  it "rejects oversized stanza bodies" do
    keypair = fuzz_keypair(3_u64)
    rng = Random.new(FUZZ_SEED + 3)
    {(FUZZ_ITERATIONS // 10), 5}.max.times do |iteration|
      expect_rejection(fuzz_oversized_stanza(rng), keypair, "oversized stanza, iteration #{iteration}")
    end
  end
end
