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

# Any outcome is acceptable except an exception that is not an Age::Error. The
# message carries the seed and the failing input so the case can be replayed.
private def fuzz_guard(target : String, iteration : Int32, input : String, & : ->) : Nil
  yield
rescue Age::Error
  nil
rescue error
  raise RuntimeError.new(
    "#{target} leaked #{error.class} (seed 0x#{FUZZ_SEED.to_s(16)}, iteration #{iteration}): " \
    "#{error.message} on #{input}", error)
end

private def fuzz_hex(data : Bytes) : String
  head = data.size > 96 ? data[0, 96] : data
  "#{head.hexstring}#{data.size > 96 ? "..." : ""} (#{data.size} bytes)"
end

# One of the four byte-level mutators above, chosen by the rng.
private def fuzz_mutate(rng : Random, data : Bytes) : Bytes
  case rng.rand(4)
  when 0 then fuzz_bit_flips(rng, data)
  when 1 then fuzz_truncate(rng, data)
  when 2 then fuzz_line_edit(rng, data)
  else        fuzz_non_utf8(rng, data)
  end
end

FUZZ_STANZA_TYPES = %w[X25519 scrypt ssh-ed25519 ssh-rsa mlkem768x25519 p256tag p256tagv2 mlkem768p256tag mlkem768p256tagv2 grease]
FUZZ_ARG_EDGES    = ["", "A", "AA", "AAA", "AAAA", "9\t", "-1", "0", "1", "21", "22", "31", "4294967296", "99999999999999999999", "a b", "\xff\xfe"]

# Structural mutation of a stanza: type, arguments and body.
private def fuzz_stanza(rng : Random, stanza : Age::Format::Stanza) : Age::Format::Stanza
  type = stanza.type
  args = stanza.args.dup
  body = stanza.body
  case rng.rand(8)
  when 0
    unless args.empty?
      index = rng.rand(args.size)
      args[index] = String.new(fuzz_bit_flips(rng, args[index].to_slice))
    end
  when 1
    args.delete_at(rng.rand(args.size)) unless args.empty?
  when 2
    args.insert(rng.rand(args.size + 1), FUZZ_ARG_EDGES.sample(rng))
  when 3
    body = fuzz_bit_flips(rng, body)
  when 4
    body = fuzz_truncate(rng, body)
  when 5
    body = body + fuzz_bytes(rng, 64)
  when 6
    type = FUZZ_STANZA_TYPES.sample(rng)
  else
    args[rng.rand(args.size)] = FUZZ_ARG_EDGES.sample(rng) unless args.empty?
  end
  Age::Format::Stanza.new(type, args, body)
end

private def fuzz_describe(stanza : Age::Format::Stanza) : String
  "stanza type=#{stanza.type.inspect} args=#{stanza.args.map { |arg| arg[0, 40] }.inspect} body=#{fuzz_hex(stanza.body)}"
end

# A deterministic Ed25519 key container and authorized_keys line (the curve
# base point as the public key), built by hand so the spec needs no ssh-keygen.
private def fuzz_ssh_string(io : IO, value : Bytes) : Nil
  io.write_bytes(value.size.to_u32, IO::ByteFormat::BigEndian)
  io.write(value)
end

private def fuzz_ssh_wire : Bytes
  base_point = Bytes.new(32) { |i| i.zero? ? 0x58_u8 : 0x66_u8 }
  io = IO::Memory.new
  fuzz_ssh_string(io, "ssh-ed25519".to_slice)
  fuzz_ssh_string(io, base_point)
  io.to_slice
end

private def fuzz_ssh_container : Bytes
  wire = fuzz_ssh_wire
  base_point = Bytes.new(32) { |i| i.zero? ? 0x58_u8 : 0x66_u8 }
  private_section = IO::Memory.new
  private_section.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  private_section.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  fuzz_ssh_string(private_section, "ssh-ed25519".to_slice)
  fuzz_ssh_string(private_section, base_point)
  fuzz_ssh_string(private_section, Bytes.new(64) { |i| i < 32 ? (i + 1).to_u8 : base_point[i - 32] })
  fuzz_ssh_string(private_section, "c".to_slice)
  private_section.write(Bytes[1, 2, 3])
  io = IO::Memory.new
  io.write("openssh-key-v1\0".to_slice)
  fuzz_ssh_string(io, "none".to_slice)
  fuzz_ssh_string(io, "none".to_slice)
  fuzz_ssh_string(io, Bytes.empty)
  io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
  fuzz_ssh_string(io, wire)
  fuzz_ssh_string(io, private_section.to_slice)
  io.to_slice
end

# Deterministic ssh-rsa key material: a 2048-bit modulus and the fixed public
# exponent 65537, with CRT fields that deliberately do not belong to the
# modulus so the parser's fallback stays reachable. SSH mpints are
# non-negative, so the values carry a leading zero byte before the top bit.
private def fuzz_ssh_rsa_bytes(size : Int32, tag : UInt8) : Bytes
  bytes = Bytes.new(size)
  size.times { |i| bytes[i] = (i * 31 + tag * 7 + 13).to_u8! }
  bytes[0] = 0x00_u8
  bytes[1] = 0xff_u8
  bytes
end

# A deterministic ssh-rsa key container and authorized_keys line, built by
# hand so the spec needs no ssh-keygen. Seeding the parser with it mutates the
# mpints (n, e, d), the CRT fields (iqmp, p, q) and the agreement between the
# public blob and the private section, none of which the ed25519 seed has.
private def fuzz_ssh_rsa_wire : Bytes
  io = IO::Memory.new
  fuzz_ssh_string(io, "ssh-rsa".to_slice)
  fuzz_ssh_string(io, Bytes[0x01_u8, 0x00_u8, 0x01_u8])
  fuzz_ssh_string(io, fuzz_ssh_rsa_bytes(257, 1_u8))
  io.to_slice
end

private def fuzz_ssh_rsa_container : Bytes
  modulus = fuzz_ssh_rsa_bytes(257, 1_u8)
  exponent = Bytes[0x01_u8, 0x00_u8, 0x01_u8]
  private_section = IO::Memory.new
  private_section.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  private_section.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  fuzz_ssh_string(private_section, "ssh-rsa".to_slice)
  fuzz_ssh_string(private_section, modulus)
  fuzz_ssh_string(private_section, exponent)
  fuzz_ssh_string(private_section, fuzz_ssh_rsa_bytes(257, 2_u8))
  fuzz_ssh_string(private_section, fuzz_ssh_rsa_bytes(129, 3_u8))
  fuzz_ssh_string(private_section, fuzz_ssh_rsa_bytes(129, 4_u8))
  fuzz_ssh_string(private_section, fuzz_ssh_rsa_bytes(129, 5_u8))
  fuzz_ssh_string(private_section, "c".to_slice)
  private_section.write(Bytes[1, 2, 3])
  io = IO::Memory.new
  io.write("openssh-key-v1\0".to_slice)
  fuzz_ssh_string(io, "none".to_slice)
  fuzz_ssh_string(io, "none".to_slice)
  fuzz_ssh_string(io, Bytes.empty)
  io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
  fuzz_ssh_string(io, fuzz_ssh_rsa_wire)
  fuzz_ssh_string(io, private_section.to_slice)
  io.to_slice
end

private def fuzz_ssh_armor(blob : Bytes) : String
  body = Base64.strict_encode(blob).scan(/.{1,70}/).map(&.[0]).join('\n')
  "-----BEGIN OPENSSH PRIVATE KEY-----\n#{body}\n-----END OPENSSH PRIVATE KEY-----\n"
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

  it "rejects mutated armored files, PEM text and base64 body alike" do
    keypair = fuzz_keypair(4_u64)
    rng = Random.new(FUZZ_SEED + 4)
    plain = Bytes.new(3_000) { |i| (i * 7).to_u8! }
    armored = Age.encrypt(plain, keypair.public_key, armor: true)
    lines = String.new(armored).lines(chomp: true)
    body = Base64.decode(lines[1..-2].join)

    FUZZ_ITERATIONS.times do |iteration|
      file = if rng.rand(2) == 0
               fuzz_mutate(rng, armored)
             else
               # Mutate the decoded binary and re-armor it, so the base64 layer stays valid.
               mutated = fuzz_mutate(rng, body)
               wrapped = Base64.strict_encode(mutated).scan(/.{1,64}/).map(&.[0]).join('\n')
               "#{lines.first}\n#{wrapped}\n#{lines.last}\n".to_slice
             end
      fuzz_guard("armored decrypt", iteration, fuzz_hex(file)) { Age.decrypt(file, keypair) }
    end
  end

  it "rejects mutated headers in Format.split, parse_header and read_header" do
    rng = Random.new(FUZZ_SEED + 5)
    file_key = Bytes.new(16, &.to_u8)
    stanzas = [
      Age::X25519Recipient.new(fuzz_keypair(5_u64).public_key).wrap(file_key),
      Age::ScryptRecipient.new("fuzz", 4).wrap(file_key),
    ]
    file = (Age::Format.write_header(stanzas, file_key) + "payload bytes here").to_slice

    FUZZ_ITERATIONS.times do |iteration|
      data = fuzz_mutate(rng, file)
      input = fuzz_hex(data)
      fuzz_guard("Format.split", iteration, input) { Age::Format.split(data) }
      fuzz_guard("Format.parse_header", iteration, input) { Age::Format.parse_header(String.new(data)) }
      fuzz_guard("Format.read_header", iteration, input) { Age::Format.read_header(IO::Memory.new(data)) }
      random = fuzz_after_magic(rng)
      fuzz_guard("Format.split random", iteration, fuzz_hex(random)) { Age::Format.split(random) }
      fuzz_guard("Format.read_header random", iteration, fuzz_hex(random)) { Age::Format.read_header(IO::Memory.new(random)) }
    end
  end

  it "rejects mutated plugin protocol messages in Plugin::Reader" do
    rng = Random.new(FUZZ_SEED + 6)
    stream = String.build do |io|
      Age::Plugin::Framing.write(io, "add-recipient", ["age1abc"], Bytes.empty)
      Age::Plugin::Framing.write(io, "recipient-stanza", ["0", "X25519", "AAAA"], Bytes.new(100, &.to_u8))
      Age::Plugin::Framing.write(io, "done", [] of String, Bytes.empty)
    end.to_slice

    FUZZ_ITERATIONS.times do |iteration|
      data = rng.rand(4) == 0 ? fuzz_bytes(rng, 300) : fuzz_mutate(rng, stream)
      fuzz_guard("Plugin::Reader", iteration, fuzz_hex(data)) do
        reader = Age::Plugin::Reader.new(IO::Memory.new(data), 4096)
        # A message boundary is always consumed, so the loop ends at EOF (an Age::Error) at the latest.
        (data.size + 1).times { reader.read_message }
      end
    end
  end

  it "rejects mutated ssh private keys, public keys and ssh stanzas" do
    rng = Random.new(FUZZ_SEED + 7)
    # Both key types seed the parsers, so the ssh-rsa mpints and CRT fields get
    # mutated next to the ed25519 seed.
    seeds = {
      {fuzz_ssh_container, fuzz_ssh_wire, "ssh-ed25519"},
      {fuzz_ssh_rsa_container, fuzz_ssh_rsa_wire, "ssh-rsa"},
    }
    heavy = {FUZZ_ITERATIONS // 4, 20}.max

    FUZZ_ITERATIONS.times do |iteration|
      container, wire, key_type = seeds[iteration % seeds.size]
      pem = fuzz_ssh_armor(container)
      line = "#{key_type} #{Base64.strict_encode(wire)} comment"

      text = if rng.rand(2) == 0
               String.new(fuzz_mutate(rng, pem.to_slice))
             else
               fuzz_ssh_armor(fuzz_mutate(rng, container))
             end
      fuzz_guard("SSH.parse_private_key", iteration, text.to_slice.hexstring[0, 192]) { Age::SSH.parse_private_key(text) }
      public_line = String.new(fuzz_mutate(rng, rng.rand(2) == 0 ? line.to_slice : Base64.strict_encode(wire).to_slice))
      fuzz_guard("SSH.parse_public_key", iteration, public_line.to_slice.hexstring[0, 192]) { Age::SSH.parse_public_key(public_line) }
    end

    container, wire, key_type = seeds[0]
    identity = Age::SSH::Identity.new(fuzz_ssh_armor(container))
    file_key = Bytes.new(16, &.to_u8)
    base = Age::SSH::Recipient.new("#{key_type} #{Base64.strict_encode(wire)} comment").wrap(file_key)
    heavy.times do |iteration|
      stanza = fuzz_stanza(rng, base)
      fuzz_guard("SSH::Identity#unwrap", iteration, fuzz_describe(stanza)) { identity.unwrap([stanza]) }
    end
  end

  it "rejects mutated scrypt stanzas through a capped ScryptIdentity" do
    rng = Random.new(FUZZ_SEED + 8)
    file_key = Bytes.new(16, &.to_u8)
    base = Age::ScryptRecipient.new("fuzz", 4).wrap(file_key)
    identity = Age::ScryptIdentity.new("fuzz", 10)
    # Every edge value is also tried on its own, so none depends on the rng.
    FUZZ_ARG_EDGES.each_with_index do |edge, index|
      stanza = Age::Format::Stanza.new("scrypt", [base.args[0], edge], base.body)
      fuzz_guard("ScryptIdentity edge log_n #{edge.inspect}", index, fuzz_describe(stanza)) { identity.unwrap([stanza]) }
    end

    {FUZZ_ITERATIONS // 4, 20}.max.times do |iteration|
      stanza = fuzz_stanza(rng, base)
      list = [stanza]
      list << stanza if rng.rand(8) == 0
      fuzz_guard("ScryptIdentity#unwrap", iteration, fuzz_describe(stanza)) { identity.unwrap(list) }
    end
  end

  it "rejects mutated stanzas of the post-quantum and tagged types" do
    rng = Random.new(FUZZ_SEED + 9)
    file_key = Bytes.new(16, &.to_u8)
    scalar = Age::Bech32.encode("age-secret-key-tag-", Bytes.new(32) { |i| (i + 1).to_u8 }).upcase
    seed = Bytes.new(32) { |i| (i + 9).to_u8 }
    tagpq = Age::Bech32.encode("age-secret-key-tagpq-", seed).upcase

    pq = Age::MLKEM768X25519Identity.new(Age.keygen_pq.secret_key.value)
    v1 = Age::P256TagIdentity.new(scalar)
    v2 = Age::P256TagV2Identity.new(scalar)
    hybrid = Age::MLKEM768P256TagV2Identity.new(tagpq)
    cases = [
      {"mlkem768x25519", pq.as(Age::Identity), Age::MLKEM768X25519Recipient.new(pq.public_key).wrap(file_key)},
      {"p256tag", v1.as(Age::Identity), Age::P256TagRecipient.new(v1.public_key).wrap(file_key)},
      {"p256tagv2", v2.as(Age::Identity), Age::P256TagV2Recipient.new(v2.public_key).wrap(file_key)},
      {"mlkem768p256tagv2", hybrid.as(Age::Identity), Age::MLKEM768P256TagV2Recipient.new(hybrid.public_key).wrap(file_key)},
    ]
    # v2 identities also take the legacy stanza, and the legacy identity must skip v2.
    cases << {"p256tagv2 identity, p256tag stanza", v2.as(Age::Identity), cases[1][2]}
    cases << {"p256tag identity, p256tagv2 stanza", v1.as(Age::Identity), cases[2][2]}

    cases.each do |name, identity, base|
      fuzz_guard("#{name} unmutated", 0, fuzz_describe(base)) { identity.unwrap([base]) }
      {FUZZ_ITERATIONS // 8, 10}.max.times do |iteration|
        stanza = fuzz_stanza(rng, base)
        fuzz_guard("#{name} unwrap", iteration, fuzz_describe(stanza)) { identity.unwrap([stanza]) }
      end
    end
  end

  # Beyond "only Age::Error escapes": whatever the parsers accept must be the one
  # encoding the writers produce. A lenient parser shows up here as a file with
  # two valid forms, which is how most of the differences from Go were found.
  it "accepts only headers that re-serialise to the same bytes" do
    rng = Random.new(FUZZ_SEED ^ 0x63616e6f6e_u64)
    file_key = Bytes.new(Age::FILE_KEY_SIZE, 3_u8)
    stanzas = [
      Age::Format::Stanza.new("X25519", [Age::Format.b64_encode(Bytes.new(32, 5_u8))], Bytes.new(32, 6_u8)),
      Age::Format::Stanza.new("grease", ["a", "b!~"], Bytes.new(48, 7_u8)),
      Age::Format::Stanza.new("x", [] of String, Bytes.new(100, 8_u8)),
    ]
    base = Age::Format.write_header(stanzas, file_key).to_slice
    accepted = 0
    FUZZ_ITERATIONS.times do |iteration|
      input = fuzz_mutate(rng, base)
      text = String.new(input)
      fuzz_guard("header canonicality", iteration, fuzz_hex(input)) do
        parsed, _, _ = Age::Format.parse_header(text)
        accepted += 1
        # Everything but the MAC value itself, which depends on the file key.
        rebuilt = Age::Format.write_header(parsed, file_key)
        unless rebuilt.rpartition("--- ")[0] == text.rpartition("--- ")[0]
          raise RuntimeError.new("accepted a second encoding of a header")
        end
      end
    end
    assert accepted > 0
  end

  it "accepts only armor that re-encodes to the same text" do
    rng = Random.new(FUZZ_SEED ^ 0x61726d6f72_u64)
    base = Age::Armor.encode(Bytes.new(5_000) { |i| (i * 89 + 11).to_u8! })
    accepted = 0
    FUZZ_ITERATIONS.times do |iteration|
      input = fuzz_mutate(rng, base)
      # Swap in bytes a lenient base64 decoder tends to let through.
      if rng.rand(2) == 0 && input.size > 100
        input = input.dup
        input[rng.rand(input.size)] = "-_=\r\n \t".to_slice.sample(rng)
      end
      fuzz_guard("armor canonicality", iteration, fuzz_hex(input)) do
        decoded = Age::Armor::Reader.new(IO::Memory.new(input)).getb_to_end
        accepted += 1
        # CRLF line ends and surrounding whitespace are the allowed variation.
        normalised = String.new(input).gsub("\r\n", "\n").strip + "\n"
        unless normalised == String.new(Age::Armor.encode(decoded))
          raise RuntimeError.new("accepted a second encoding of armored data")
        end
      end
    end
    assert accepted > 0
  end

  it "never releases altered plaintext" do
    rng = Random.new(FUZZ_SEED ^ 0x7374726561_u64)
    keypair = fuzz_keypair(0x73_u64)
    plaintext = Bytes.new(70_000) { |i| (i * 17).to_u8! }
    sealed = Age.encrypt(plaintext, keypair.public_key)
    {FUZZ_ITERATIONS // 10, 1}.max.times do |iteration|
      input = fuzz_mutate(rng, sealed)
      output = IO::Memory.new
      fuzz_guard("released plaintext", iteration, fuzz_hex(input)) do
        Age.decrypt(IO::Memory.new(input), output, keypair)
        raise RuntimeError.new("accepted an altered file") unless input == sealed
      end
      released = output.to_slice
      assert released == plaintext[0, released.size], "iteration #{iteration} released altered plaintext"
    end
  end
end
