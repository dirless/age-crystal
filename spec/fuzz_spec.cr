require "./support/minitest_helper"
require "file_utils"

# Randomized robustness corpus for the public decrypt path.
#
# Every hostile file has to be rejected with Age::Error. An IndexError,
# NilAssertionError, OverflowError or InvalidByteSequenceError escaping instead is
# a parser bug the caller has no way to handle, so it counts as a failure here.
#
# The default seed is fixed and each test's keypair is derived from it, so the
# mutation stream is identical on every run. AGE_FUZZ_SEED overrides it (decimal
# or 0x hex), which is how the nightly job varies its corpus while still
# printing a seed that reproduces a failure. AGE_FUZZ_ITERATIONS raises the
# corpus size, for example AGE_FUZZ_ITERATIONS=20000.
#
# Every failure message names the seed, test and iteration, and the complete
# failing input is written under AGE_FUZZ_REPRO_DIR (Dir.tempdir by default) as
# age-fuzz-<test>-seed-<hex>-iter-<n>.bin. The input is also printed as hex, so
# even tests whose base ciphertext came from Random::Secure (Age.encrypt) replay
# byte for byte from the saved file rather than only from the seed.

private DEFAULT_FUZZ_SEED = 0x6167655f66757a7a_u64 # "age_fuzz"
private FUZZ_SEED         = begin
  raw = ENV["AGE_FUZZ_SEED"]?
  if raw.nil? || raw.empty?
    DEFAULT_FUZZ_SEED
  elsif raw.starts_with?("0x") || raw.starts_with?("0X")
    raw[2..].to_u64(16)
  else
    raw.to_u64
  end
end
private FUZZ_ITERATIONS = (ENV["AGE_FUZZ_ITERATIONS"]? || "400").to_i
private FUZZ_MAGIC      = "age-encryption.org/v1\n"
private FUZZ_SH         = Process.find_executable("sh")

if ENV["AGE_FUZZ_SEED"]?.try { |value| !value.empty? }
  STDERR.puts "AGE_FUZZ_SEED=#{FUZZ_SEED} (0x#{FUZZ_SEED.to_s(16)}), AGE_FUZZ_ITERATIONS=#{FUZZ_ITERATIONS}"
end

private class FuzzFailure < RuntimeError
end

# Hands out at most `@step` bytes per read, so a parser has to survive being fed
# a header, armor block, or payload one byte at a time.
private class FuzzTrickleIO < IO
  def initialize(@data : Bytes, @step : Int32)
    @pos = 0
  end

  def read(slice : Bytes) : Int32
    return 0 if @pos >= @data.size

    count = Math.min(Math.min(@step, slice.size), @data.size - @pos)
    @data[@pos, count].copy_to(slice)
    @pos += count
    count
  end

  def write(slice : Bytes) : NoReturn
    raise IO::Error.new "read only"
  end
end

private def fuzz_persist(target : String, iteration : Int32, input : Bytes) : String
  dir = ENV["AGE_FUZZ_REPRO_DIR"]?
  dir = Dir.tempdir if dir.nil? || dir.empty?
  Dir.mkdir_p(dir)
  slug = target.downcase.gsub(/[^a-z0-9]+/, "_").strip('_')
  slug = "input" if slug.empty?
  slug = slug[0, 80]
  path = File.join(dir, "age-fuzz-#{slug}-seed-#{FUZZ_SEED.to_s(16)}-iter-#{iteration}.bin")
  File.write(path, input)
  path
rescue error
  "(could not write repro file: #{error.message})"
end

private def fuzz_detail(target : String, iteration : Int32, input : Bytes) : String
  path = fuzz_persist(target, iteration, input)
  "seed 0x#{FUZZ_SEED.to_s(16)} / #{FUZZ_SEED}, iteration #{iteration}, repro #{path}, " \
  "full input hex: #{input.hexstring}"
end

private def fuzz_fail(target : String, iteration : Int32, input : Bytes, message : String) : NoReturn
  raise FuzzFailure.new("#{target}: #{message} (#{fuzz_detail(target, iteration, input)})")
end

private def fuzz_with_timeout(
  target : String,
  iteration : Int32,
  input : Bytes,
  seconds : Time::Span = 5.seconds,
  &block : -> T
) : T forall T
  done = Channel(T | Exception).new(1)
  spawn do
    done.send(block.call)
  rescue ex
    done.send(ex)
  end
  select
  when result = done.receive
    raise result if result.is_a?(Exception)
    result.as(T)
  when timeout(seconds)
    fuzz_fail(target, iteration, input, "timed out after #{seconds}")
  end
end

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
# message carries the seed, iteration, complete input and repro path so the
# case can be replayed.
private def fuzz_guard(target : String, iteration : Int32, input : Bytes, & : ->) : Nil
  yield
rescue ex : FuzzFailure
  raise ex
rescue Age::Error
  nil
rescue error
  raise RuntimeError.new(
    "#{target} leaked #{error.class}: #{error.message} (#{fuzz_detail(target, iteration, input)})", error)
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
  "stanza type=#{stanza.type.inspect} args=#{stanza.args.map(&.inspect).inspect} body=#{stanza.body.hexstring}"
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
  # RSA arithmetic needs an odd modulus; keep the deterministic pattern usable
  # as a real OAEP key as well as a parser seed.
  bytes[size - 1] |= 1_u8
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

# A real 1024-bit RSA key (e = 65537), copied from spec/rsa_spec.cr. The
# hand-built ssh-rsa seeds above deliberately have invalid CRT parameters, so
# this key gives the unwrap loop a valid CRT identity as well as the fallback.
private FUZZ_RSA_N = "e89a3e41d4217f7d1c6d77dee4d0453b78fb5524c8de60995e9892020100ce60" \
                     "6896a8a31a7af33484a9bfeb9aad6db8f8b7a863a41e4229cf14ba3c875142a3" \
                     "8172d2f60294629768730c2fb29df2760de97a85907edfa6c93f7100c690529c" \
                     "7c2d2893e353fbca80b2742b3a38bb6faa80b3c3f306b71a8908841b32ee06d9"
private FUZZ_RSA_D = "22e0b60322eedef200a83d7833b1332066d4b100b209fe4c210e199ea94dd8a4" \
                     "462a8920e3e099c53f3b40e6f02b9f2f44442dc0bb243a6190869822695bfaf4" \
                     "c64d5e0a1e2b5ae07d85793162b5866ff8928d4e06f659b53b249369285a5a95" \
                     "efafaa70e0ce2597d2b8de9ac6c755366420c6e9526823e9ce1c8466ae295801"
private FUZZ_RSA_P = "f74375205dd31a03b1ba947574abccaf102950d761d1f39271e86bc32618048e" \
                     "4d11e05f4f1c66c7e0353db6265c8f7dfaf95638b2b05f5fd7ed80ef50371b01"
private FUZZ_RSA_Q = "f0d22ca362e9a2820a8020a4ce08d579e8316f31cf3749320af6e10988196765" \
                     "28feba29b59d0a012f97eea51438cedf48f67f1ee5f4979b60d5c19f6e8723d9"
private FUZZ_RSA_IQMP = "ceb2517f2d6b3014c2569d544a658493b96d860f4b1b947a69039e4d362e4c19" \
                        "cba8581f87b9013ff7de2e7ef9630b3489c07ca25ed6c1fcf231a7920ac20b68"

private def fuzz_ssh_mpint(value : Bytes) : Bytes
  return value if !value.empty? && (value[0] & 0x80_u8) == 0

  padded = Bytes.new(value.size + 1)
  value.copy_to(padded + 1)
  padded
end

private def fuzz_ssh_rsa_crt_wire : Bytes
  io = IO::Memory.new
  fuzz_ssh_string(io, "ssh-rsa".to_slice)
  fuzz_ssh_string(io, Bytes[0x01_u8, 0x00_u8, 0x01_u8])
  fuzz_ssh_string(io, fuzz_ssh_mpint(FUZZ_RSA_N.hexbytes))
  io.to_slice
end

private def fuzz_ssh_rsa_crt_container(with_valid_crt : Bool = true) : Bytes
  n = fuzz_ssh_mpint(FUZZ_RSA_N.hexbytes)
  p = fuzz_ssh_mpint(FUZZ_RSA_P.hexbytes)
  q = fuzz_ssh_mpint(FUZZ_RSA_Q.hexbytes)
  if !with_valid_crt
    p, q = q, p
  end
  private_section = IO::Memory.new
  private_section.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  private_section.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  fuzz_ssh_string(private_section, "ssh-rsa".to_slice)
  fuzz_ssh_string(private_section, n)
  fuzz_ssh_string(private_section, Bytes[0x01_u8, 0x00_u8, 0x01_u8])
  fuzz_ssh_string(private_section, fuzz_ssh_mpint(FUZZ_RSA_D.hexbytes))
  fuzz_ssh_string(private_section, fuzz_ssh_mpint(FUZZ_RSA_IQMP.hexbytes))
  fuzz_ssh_string(private_section, p)
  fuzz_ssh_string(private_section, q)
  fuzz_ssh_string(private_section, "c".to_slice)
  private_section.write(Bytes[1, 2, 3])
  io = IO::Memory.new
  io.write("openssh-key-v1\0".to_slice)
  fuzz_ssh_string(io, "none".to_slice)
  fuzz_ssh_string(io, "none".to_slice)
  fuzz_ssh_string(io, Bytes.empty)
  io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
  fuzz_ssh_string(io, fuzz_ssh_rsa_crt_wire)
  fuzz_ssh_string(io, private_section.to_slice)
  io.to_slice
end

private def fuzz_ssh_rsa_crt_stanza(file_key : Bytes) : Age::Format::Stanza
  modulus = FUZZ_RSA_N.hexbytes
  ciphertext = Age::RSA.oaep_encrypt(
    modulus, Bytes[0x01_u8, 0x00_u8, 0x01_u8], file_key, Age::SSH::RSA_INFO)
  Age::Format::Stanza.new("ssh-rsa", [Age::SSH.tag(fuzz_ssh_rsa_crt_wire)], ciphertext)
end

# Keep the stanza type and tag argument intact so identity.unwrap passes the
# tag check and enters its EdDSA, OAEP or CRT code path, then mutate the body
# (and, for ssh-ed25519, sometimes the ephemeral argument).
private def fuzz_matching_tag_stanza(
  rng : Random,
  base : Age::Format::Stanza,
  iteration : Int32,
) : Age::Format::Stanza
  args = base.args.dup
  body = case iteration % 5
         when 0 then fuzz_bit_flips(rng, base.body)
         when 1 then fuzz_truncate(rng, base.body)
         when 2 then base.body + fuzz_bytes(rng, 32)
         when 3 then Bytes.new(base.body.size) { rng.rand(256).to_u8! }
         else
           mutated = base.body.dup
           unless mutated.empty?
             mutated[rng.rand(mutated.size)] ^= 1_u8 << rng.rand(8)
           end
           mutated
         end
  if base.type == Age::SSH::ED25519_TYPE && args.size == 2 && iteration % 3 == 0
    args[1] = case iteration % 4
              when 0 then Age::Format.b64_encode(Bytes.new(32))
              when 1 then ""
              when 2 then Age::Format.b64_encode(Bytes.new(31) { rng.rand(256).to_u8! })
              else        Age::Format.b64_encode(Bytes.new(32) { rng.rand(256).to_u8! })
              end
  end
  Age::Format::Stanza.new(base.type, args, body)
end

# An independent canonical formatter for header bytes before the footer. It uses
# stdlib Base64 rather than Format.b64_encode, so a shared parser/writer
# divergence from Go cannot hide inside Format.write_header.
private def fuzz_canonical_header_prefix(stanzas : Array(Age::Format::Stanza)) : String
  String.build do |io|
    io << FUZZ_MAGIC
    stanzas.each do |stanza|
      io << "-> " << stanza.type
      stanza.args.each { |arg| io << ' ' << arg }
      io << '\n'
      encoded = Base64.strict_encode(stanza.body).rstrip('=')
      if encoded.empty?
        io << '\n'
      else
        offset = 0
        while offset < encoded.size
          stop = Math.min(offset + 64, encoded.size)
          io << encoded[offset, stop - offset] << '\n'
          offset = stop
        end
        io << '\n' if encoded.size % 64 == 0
      end
    end
    io << "---"
  end
end

# Finds the end of the header without using Format.split or parse_header.
private def fuzz_header_end(data : Bytes) : Int32
  position = 0
  while position < data.size
    newline = position
    while newline < data.size && data[newline] != 0x0a_u8
      newline += 1
    end
    footer = newline - position >= 4 &&
             data[position] == 45_u8 && data[position + 1] == 45_u8 &&
             data[position + 2] == 45_u8 && data[position + 3] == 32_u8
    if footer
      return newline < data.size ? newline + 1 : newline
    end
    return data.size if newline >= data.size
    position = newline + 1
  end
  data.size
end

private def fuzz_testkit_payload(name : String) : Bytes
  raw = File.read(File.join(__DIR__, "testdata", "age_testkit", name)).to_slice
  position = 0
  loop do
    newline = raw[position..].index(0x0a_u8) || raise "#{name}: no metadata terminator"
    line_length = newline
    position += newline + 1
    break if line_length == 0
  end
  raw[position..]
end

private def fuzz_read_identity(path : String) : Age::Identity
  line = File.read(path).lines.find(&.starts_with?("AGE-SECRET-KEY-")) || raise "#{path} has no secret key line"
  Age::X25519Identity.new(Age::SecretKey.new(line.strip))
end

private def fuzz_check_recorded_header(
  name : String,
  file : Bytes,
  identity : Age::Identity? = nil,
  file_key : Bytes? = nil,
) : Nil
  header_end = fuzz_header_end(file)
  header = String.new(file[0, header_end])
  stanzas, mac, mac_input = begin
    Age::Format.parse_header(header)
  rescue ex : Age::Error
    fuzz_fail("recorded header #{name}", 0, header.to_slice, "parser rejected it: #{ex.message}")
  end
  key = file_key
  if key.nil? && identity
    key = identity.unwrap(stanzas)
  end
  fuzz_fail("recorded header #{name}", 0, header.to_slice, "identity did not unwrap it") unless key

  expected_prefix = fuzz_canonical_header_prefix(stanzas)
  expected_mac = Base64.strict_encode(mac).rstrip('=')
  unless header == expected_prefix + " " + expected_mac + "\n"
    fuzz_fail("recorded header #{name}", 0, header.to_slice, "header bytes are not canonically encoded")
  end
  unless mac_input == expected_prefix
    fuzz_fail("recorded header #{name}", 0, header.to_slice, "MAC input does not match the raw header bytes")
  end
  rebuilt = Age::Format.write_header(stanzas, key)
  unless rebuilt == header
    fuzz_fail("recorded header #{name}", 0, header.to_slice, "Format.write_header diverges from recorded bytes")
  end
end

# Random hostile plugin replies: complete, truncated, malformed, or a mix of
# state-machine transitions. Framing is used only to build valid messages; the
# mutation of the sequence is what the state machine has to survive.
private def fuzz_plugin_message(io : IO, rng : Random) : Nil
  case rng.rand(10)
  when 0
    Age::Plugin::Framing.write(io, "recipient-stanza", ["0", "X25519", "abc"], fuzz_bytes(rng, 48))
  when 1
    index = %w[1 abc -1].sample(rng)
    Age::Plugin::Framing.write(io, "recipient-stanza", [index, "X25519"], fuzz_bytes(rng, 48))
  when 2
    Age::Plugin::Framing.write(io, "recipient-stanza", [] of String, Bytes.empty)
  when 3
    args = ["0", "X25519"] + Array.new(rng.rand(1..131), "a")
    Age::Plugin::Framing.write(io, "recipient-stanza", args, fuzz_bytes(rng, 16))
  when 4
    Age::Plugin::Framing.write(io, "error", [] of String, fuzz_bytes(rng, 80))
  when 5
    Age::Plugin::Framing.write(io, "done")
  when 6
    Age::Plugin::Framing.write(io, "file-key", ["0"], Bytes.new(rng.rand(0..24)) { rng.rand(256).to_u8! })
  when 7
    kind = %w[msg request-public request-secret confirm].sample(rng)
    Age::Plugin::Framing.write(io, kind, [] of String, fuzz_bytes(rng, 80))
  when 8
    Age::Plugin::Framing.write(io, "grease-#{rng.rand(65_536).to_s(16)}", [] of String, fuzz_bytes(rng, 8))
  else
    io.write(fuzz_bytes(rng, 32))
  end
end

private def fuzz_plugin_reply(rng : Random) : Bytes
  return Bytes.empty if rng.rand(10) == 0

  io = IO::Memory.new
  rng.rand(1..6).times { fuzz_plugin_message(io, rng) }
  io.to_slice
end

# Emits the reply file, then closes stdout so a truncated reply reaches the
# client as EOF instead of hanging, and finally drains stdin so acknowledgements
# do not block the plugin side.
private def fuzz_write_plugin_stub(dir : String, name : String) : String
  script = File.join(dir, name)
  File.write(script, <<-SH)
    #!/bin/sh
    cat "$1" || true
    exec 1>&-
    cat > /dev/null || true
    SH
  File.chmod(script, 0o755)
  script
end

describe "Age.decrypt hostile input" do
  # Fails the current test unless the file is rejected as an Age::Error.
  def expect_rejection(file : Bytes, keypair : Age::Keypair, context : String, iteration : Int32) : Nil
    begin
      Age.decrypt(file, keypair)
    rescue Age::Error
      return
    rescue error
      raise RuntimeError.new(
        "decrypt leaked #{error.class} (#{context}; #{fuzz_detail("decrypt #{context}", iteration, file)}): #{error.message}", error)
    end
    fuzz_fail("decrypt #{context}", iteration, file, "accepted hostile input")
  end

  it "rejects uniformly random files with Age::Error only" do
    keypair = fuzz_keypair(0_u64)
    rng = Random.new(FUZZ_SEED)
    FUZZ_ITERATIONS.times do |iteration|
      expect_rejection(fuzz_bytes(rng, 512), keypair, "random bytes, iteration #{iteration}", iteration)
    end
  end

  it "rejects random bytes behind a valid magic line" do
    keypair = fuzz_keypair(1_u64)
    rng = Random.new(FUZZ_SEED + 1)
    FUZZ_ITERATIONS.times do |iteration|
      expect_rejection(fuzz_after_magic(rng), keypair, "after magic, iteration #{iteration}", iteration)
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
      expect_rejection(file, keypair, "mutated ciphertext, iteration #{iteration}, #{name}, size #{file.size}", iteration)
    end
  end

  it "rejects oversized stanza bodies" do
    keypair = fuzz_keypair(3_u64)
    rng = Random.new(FUZZ_SEED + 3)
    {(FUZZ_ITERATIONS // 10), 5}.max.times do |iteration|
      expect_rejection(fuzz_oversized_stanza(rng), keypair, "oversized stanza, iteration #{iteration}", iteration)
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
      fuzz_guard("armored decrypt", iteration, file) { Age.decrypt(file, keypair) }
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
      fuzz_guard("Format.split", iteration, data) { Age::Format.split(data) }
      fuzz_guard("Format.parse_header", iteration, data) { Age::Format.parse_header(String.new(data)) }
      fuzz_guard("Format.read_header", iteration, data) { Age::Format.read_header(IO::Memory.new(data)) }
      random = fuzz_after_magic(rng)
      fuzz_guard("Format.split random", iteration, random) { Age::Format.split(random) }
      fuzz_guard("Format.read_header random", iteration, random) { Age::Format.read_header(IO::Memory.new(random)) }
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
      fuzz_guard("Plugin::Reader", iteration, data) do
        reader = Age::Plugin::Reader.new(IO::Memory.new(data), 4096)
        # A message boundary is always consumed, so the loop ends at EOF (an Age::Error) at the latest.
        (data.size + 1).times { reader.read_message }
      end
    end
  end

  it "rejects hostile plugin state machine sequences through Recipient and Identity" do
    skip_cli "sh not installed" unless FUZZ_SH
    sh = FUZZ_SH || raise "sh not installed"
    rng = Random.new(FUZZ_SEED + 10)
    iterations = Math.min({FUZZ_ITERATIONS // 20, 5}.max, 100)
    dir = File.join(Dir.tempdir, "age-fuzz-plugin-#{Random::Secure.hex(8)}")
    Dir.mkdir_p(dir)
    begin
      script = fuzz_write_plugin_stub(dir, "plugin")
      file_key = Bytes.new(Age::FILE_KEY_SIZE, &.to_u8)
      stanza = Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 1_u8))
      iterations.times do |iteration|
        reply_bytes = fuzz_plugin_reply(rng)
        path = File.join(dir, "reply-#{iteration}.bin")
        File.write(path, reply_bytes)
        if iteration.even?
          recipient = Age::Plugin::Recipient.new([sh, script, path], "age1plugin1test")
          fuzz_guard("Plugin::Recipient#wrap state machine", iteration, reply_bytes) do
            fuzz_with_timeout("Plugin::Recipient#wrap state machine", iteration, reply_bytes) do
              recipient.wrap(file_key)
            end
          end
        else
          identity = Age::Plugin::Identity.new([sh, script, path], "AGE-PLUGIN-TEST-1XYZ")
          fuzz_guard("Plugin::Identity#unwrap state machine", iteration, reply_bytes) do
            fuzz_with_timeout("Plugin::Identity#unwrap state machine", iteration, reply_bytes) do
              identity.unwrap([stanza])
            end
          end
        end
      end
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it "rejects mutated ssh private keys, public keys and ssh stanzas" do
    rng = Random.new(FUZZ_SEED + 7)
    # Both key types seed the parsers, so the ssh-rsa mpints and CRT fields get
    # mutated next to the ed25519 seed. The valid CRT key adds a realistic
    # starting point for those fields.
    ed_seed = {fuzz_ssh_container, fuzz_ssh_wire, "ssh-ed25519"}
    fake_rsa_seed = {fuzz_ssh_rsa_container, fuzz_ssh_rsa_wire, "ssh-rsa"}
    crt_container = fuzz_ssh_rsa_crt_container
    crt_wire = fuzz_ssh_rsa_crt_wire
    seeds = [ed_seed, fake_rsa_seed, {crt_container, crt_wire, "ssh-rsa"}]

    FUZZ_ITERATIONS.times do |iteration|
      container, wire, key_type = seeds[iteration % seeds.size]
      pem = fuzz_ssh_armor(container)
      line = "#{key_type} #{Base64.strict_encode(wire)} comment"

      text = if rng.rand(2) == 0
               String.new(fuzz_mutate(rng, pem.to_slice))
             else
               fuzz_ssh_armor(fuzz_mutate(rng, container))
             end
      fuzz_guard("SSH.parse_private_key", iteration, text.to_slice) { Age::SSH.parse_private_key(text) }
      public_line = String.new(fuzz_mutate(rng, rng.rand(2) == 0 ? line.to_slice : Base64.strict_encode(wire).to_slice))
      fuzz_guard("SSH.parse_public_key", iteration, public_line.to_slice) { Age::SSH.parse_public_key(public_line) }
    end

    file_key = Bytes.new(16, &.to_u8)
    heavy = {FUZZ_ITERATIONS // 4, 20}.max
    rsa_iterations = Math.min({FUZZ_ITERATIONS // 200, 4}.max, 8)

    ed_identity = Age::SSH::Identity.new(fuzz_ssh_armor(ed_seed[0]))
    ed_base = Age::SSH::Recipient.new(
      "#{ed_seed[2]} #{Base64.strict_encode(ed_seed[1])} comment").wrap(file_key)
    fake_rsa_identity = Age::SSH::Identity.new(fuzz_ssh_armor(fake_rsa_seed[0]))
    fake_rsa_base = Age::SSH::Recipient.new(
      "#{fake_rsa_seed[2]} #{Base64.strict_encode(fake_rsa_seed[1])} comment").wrap(file_key)
    crt_identity = Age::SSH::Identity.new(fuzz_ssh_armor(crt_container))
    invalid_crt_identity = Age::SSH::Identity.new(fuzz_ssh_armor(fuzz_ssh_rsa_crt_container(with_valid_crt: false)))
    crt_base = fuzz_ssh_rsa_crt_stanza(file_key)
    unless crt_identity.unwrap([crt_base]) == file_key
      fuzz_fail("SSH::Identity#unwrap crt baseline", 0, fuzz_describe(crt_base).to_slice,
        "valid CRT key did not unwrap its own stanza")
    end

    identities = [
      {"ssh-ed25519", ed_identity, ed_base, heavy, heavy},
      {"ssh-rsa fallback", fake_rsa_identity, fake_rsa_base, 1, 1},
      {"ssh-rsa crt", crt_identity, crt_base, rsa_iterations, rsa_iterations},
      {"ssh-rsa invalid crt", invalid_crt_identity, crt_base, rsa_iterations, rsa_iterations},
    ]

    identities.each do |name, identity, base, random_count, matching_count|
      random_count.times do |iteration|
        stanza = fuzz_stanza(rng, base)
        fuzz_guard("#{name} SSH::Identity#unwrap", iteration, fuzz_describe(stanza).to_slice) do
          identity.unwrap([stanza])
        end
      end
      matching_count.times do |iteration|
        stanza = fuzz_matching_tag_stanza(rng, base, iteration)
        fuzz_guard("#{name} SSH::Identity#unwrap matching tag", iteration, fuzz_describe(stanza).to_slice) do
          identity.unwrap([stanza])
        end
      end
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
      fuzz_guard("ScryptIdentity edge log_n #{edge.inspect}", index, fuzz_describe(stanza).to_slice) { identity.unwrap([stanza]) }
    end

    {FUZZ_ITERATIONS // 4, 20}.max.times do |iteration|
      stanza = fuzz_stanza(rng, base)
      list = [stanza]
      list << stanza if rng.rand(8) == 0
      fuzz_guard("ScryptIdentity#unwrap", iteration, fuzz_describe(stanza).to_slice) { identity.unwrap(list) }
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
      fuzz_guard("#{name} unmutated", 0, fuzz_describe(base).to_slice) { identity.unwrap([base]) }
      {FUZZ_ITERATIONS // 8, 10}.max.times do |iteration|
        stanza = fuzz_stanza(rng, base)
        fuzz_guard("#{name} unwrap", iteration, fuzz_describe(stanza).to_slice) { identity.unwrap([stanza]) }
      end
    end
  end

  # Beyond "only Age::Error escapes": whatever the parser accepts must be in
  # the canonical byte layout. This checks the raw header against an
  # independent formatter (stdlib Base64, not Format.write_header), so a shared
  # parser/writer divergence from Go cannot hide in a round trip.
  it "accepts only headers in the canonical byte layout" do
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
      fuzz_guard("header canonicality", iteration, input) do
        parsed, mac, mac_input = Age::Format.parse_header(text)
        accepted += 1
        before, separator, footer = text.rpartition("--- ")
        expected_prefix = fuzz_canonical_header_prefix(parsed)
        unless separator == "--- " && before + "---" == expected_prefix
          fuzz_fail("header canonicality", iteration, input, "accepted a non-canonical header prefix")
        end
        expected_footer = separator + Base64.strict_encode(mac).rstrip('=') + "\n"
        unless separator + footer == expected_footer
          fuzz_fail("header canonicality", iteration, input, "accepted a non-canonical footer")
        end
        unless mac_input == expected_prefix
          fuzz_fail("header canonicality", iteration, input, "MAC input does not match the raw header bytes")
        end
      end
    end
    assert accepted > 0
  end

  # Recorded headers from the Go CLI and the C2SP testkit are independent
  # oracles: parsing and Format.write_header must reproduce their bytes exactly.
  it "reproduces recorded Go and testkit header bytes exactly" do
    testdata = File.join(__DIR__, "testdata")
    fixtures = [
      {"go_test.age", "go_test.key"},
      {"multi_test.age", "multi_test.key"},
      {"ssh_test.age", "crystal_test.key"},
    ]
    fixtures.each do |name, key_name|
      file = File.read(File.join(testdata, name)).to_slice
      fuzz_check_recorded_header(name, file, fuzz_read_identity(File.join(testdata, key_name)))
    end

    testkit_key = "59454c4c4f57205355424d4152494e45".hexbytes
    ["stanza_empty_body", "stanza_empty_last_line", "stanza_valid_characters",
     "x25519_grease", "x25519_multiple_recipients"].each do |name|
      fuzz_check_recorded_header(name, fuzz_testkit_payload(name), file_key: testkit_key)
    end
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
      fuzz_guard("armor canonicality", iteration, input) do
        decoded = Age::Armor::Reader.new(IO::Memory.new(input)).getb_to_end
        accepted += 1
        # CRLF line ends and surrounding whitespace are the allowed variation.
        normalised = String.new(input).gsub("\r\n", "\n").strip + "\n"
        unless normalised == String.new(Age::Armor.encode(decoded))
          fuzz_fail("armor canonicality", iteration, input, "accepted a second encoding of armored data")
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
      fuzz_guard("released plaintext", iteration, input) do
        Age.decrypt(IO::Memory.new(input), output, keypair)
        unless input == sealed
          fuzz_fail("released plaintext", iteration, input, "accepted an altered file")
        end
      end
      released = output.to_slice
      unless released == plaintext[0, released.size]
        fuzz_fail("released plaintext", iteration, input, "released altered plaintext")
      end
    end
  end

  it "handles one-byte reads across decrypt, armor and plugin framing" do
    keypair = fuzz_keypair(0x51_u64)
    plaintext = Bytes.new(4_000) { |i| (i * 13).to_u8! }
    binary = Age.encrypt(plaintext, keypair.public_key)
    armored = Age.encrypt(plaintext, keypair.public_key, armor: true)

    output = IO::Memory.new
    Age.decrypt(FuzzTrickleIO.new(binary, 1), output, keypair)
    assert_equal plaintext, output.to_slice

    output = IO::Memory.new
    Age.decrypt(FuzzTrickleIO.new(armored, 1), output, keypair)
    assert_equal plaintext, output.to_slice

    armor_plain = Bytes.new(2_000) { |i| (i * 29).to_u8! }
    armored_plain = Age::Armor.encode(armor_plain)
    decoded = Age::Armor::Reader.new(FuzzTrickleIO.new(armored_plain, 1)).getb_to_end
    assert_equal armor_plain, decoded

    truncated = binary[0, binary.size - 1]
    assert_raises(Age::Error) do
      Age.decrypt(FuzzTrickleIO.new(truncated, 1), IO::Memory.new, keypair)
    end

    message_bytes = Age::Plugin::Framing.encode("x", ["abc"], Bytes.new(100, 7_u8)).to_slice
    message = Age::Plugin::Reader.new(FuzzTrickleIO.new(message_bytes, 1)).read_message
    assert_equal "x", message.type
    assert_equal ["abc"], message.args
    assert_equal Bytes.new(100, 7_u8), message.body
  end
end
