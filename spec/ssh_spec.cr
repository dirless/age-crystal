require "./support/minitest_helper"
require "../src/age/ssh"
require "base64"
require "file_utils"

# Throwaway OpenSSH ed25519 keys, generated once with
# `ssh-keygen -t ed25519 -N "" -C <comment>`. They are embedded so the private
# key parser, the seed to X25519 scalar derivation and the round trips need no
# binary on the machine, and they protect nothing. The second key only exists to
# prove that a header for one key is not unwrapped by another.
ED25519_PRIVATE_KEY = <<-PEM
  -----BEGIN OPENSSH PRIVATE KEY-----
  b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
  QyNTUxOQAAACBk7jtVlmaBIaUEDS2Me1B54EHOjkZmJR5aMQHRfhes0wAAAKDPv+ocz7/q
  HAAAAAtzc2gtZWQyNTUxOQAAACBk7jtVlmaBIaUEDS2Me1B54EHOjkZmJR5aMQHRfhes0w
  AAAEAbfO0+t1+3QwKfxTZv/doqwX2SrhmjEn50/NPCzp0yrWTuO1WWZoEhpQQNLYx7UHng
  Qc6ORmYlHloxAdF+F6zTAAAAF2FnZS1jcnlzdGFsLXNoYTUxMi10ZXN0AQIDBAUG
  -----END OPENSSH PRIVATE KEY-----
  PEM

OTHER_ED25519_PRIVATE_KEY = <<-PEM
  -----BEGIN OPENSSH PRIVATE KEY-----
  b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
  QyNTUxOQAAACCNp80AViLsXLz0NS/1JNMdNd63/BNWIMV4r8pMgUlk+gAAAJhGtg2mRrYN
  pgAAAAtzc2gtZWQyNTUxOQAAACCNp80AViLsXLz0NS/1JNMdNd63/BNWIMV4r8pMgUlk+g
  AAAEBCh3IDG+w0WI8erIVSPbXmZON1MS3zWcGSv+ksR5T5hY2nzQBWIuxcvPQ1L/Uk0x01
  3rf8E1YgxXivykyBSWT6AAAAFWFnZS1jcnlzdGFsLXdyb25nLWtleQ==
  -----END OPENSSH PRIVATE KEY-----
  PEM

SSH_CONTAINER_MAGIC = "openssh-key-v1\0"
SSH_BEGIN_MARKER    = "-----BEGIN OPENSSH PRIVATE KEY-----"
SSH_END_MARKER      = "-----END OPENSSH PRIVATE KEY-----"

private def run_age_cli(args : Array(String), input : Bytes) : {Bool, Bytes}
  cli = Process.find_executable("age") || raise "age CLI not installed"
  captured = IO::Memory.new
  status = Process.run(cli, args: args, input: IO::Memory.new(input), output: captured, error: Process::Redirect::Close)
  {status.success?, captured.to_slice.dup}
end

# Minimal SSH wire encoding for a public key blob.
private def ssh_wire(type : String, key : Bytes) : Bytes
  io = IO::Memory.new
  io.write_bytes(type.bytesize.to_u32, IO::ByteFormat::BigEndian)
  io.write(type.to_slice)
  io.write_bytes(key.size.to_u32, IO::ByteFormat::BigEndian)
  io.write(key)
  io.to_slice
end

private def put_ssh_string(io : IO, value : Bytes) : Nil
  io.write_bytes(value.size.to_u32, IO::ByteFormat::BigEndian)
  io.write(value)
end

# Decodes the armored body of an OpenSSH private key so a test can rebuild the
# container with one field changed.
private def openssh_blob(pem : String) : Bytes
  tail = pem.split(SSH_BEGIN_MARKER)[1]? || raise "missing private key BEGIN marker"
  body = tail.split(SSH_END_MARKER)[0]? || raise "missing private key END marker"
  Age::Format.b64_decode_padded(body.gsub(Regex.new("\\s"), ""))
end

# Everything before the key count, plus the public and private key blobs.
private def openssh_parts(pem : String) : {Bytes, Bytes, Bytes}
  blob = openssh_blob(pem)
  _, rest = Age::SSH.read_string(blob, SSH_CONTAINER_MAGIC.size)
  _, rest = Age::SSH.read_string(rest, 0)
  _, rest = Age::SSH.read_bytes(rest, 0)
  raise "truncated container" if rest.size < 4

  prefix = blob[0, blob.size - rest.size]
  public_blob, rest = Age::SSH.read_bytes(rest[4, rest.size - 4], 0)
  private_blob, _ = Age::SSH.read_bytes(rest, 0)
  {prefix, public_blob, private_blob}
end

private def rebuild_container(
  pem : String,
  public_blob : Bytes? = nil,
  private_blob : Bytes? = nil,
  count : UInt32 = 1_u32,
) : Bytes
  prefix, embedded_public, embedded_private = openssh_parts(pem)
  io = IO::Memory.new
  io.write(prefix)
  io.write_bytes(count, IO::ByteFormat::BigEndian)
  put_ssh_string(io, public_blob || embedded_public)
  put_ssh_string(io, private_blob || embedded_private)
  io.to_slice
end

# Armors a container the way ssh-keygen does, wrapped at 70 columns.
private def armor_container(blob : Bytes) : String
  encoded = Base64.strict_encode(blob)
  body = String.build do |io|
    pos = 0
    while pos < encoded.size
      io.puts encoded[pos, Math.min(70, encoded.size - pos)]
      pos += 70
    end
  end
  "#{SSH_BEGIN_MARKER}\n#{body}#{SSH_END_MARKER}\n"
end

# The smallest container that reaches the cipher and KDF check, with the names
# ssh-keygen writes for a passphrase-protected key. The private blob is never
# reached, so its content does not matter.
private def bcrypt_container : Bytes
  io = IO::Memory.new
  io.write(SSH_CONTAINER_MAGIC.to_slice)
  put_ssh_string(io, "aes256-ctr".to_slice)
  put_ssh_string(io, "bcrypt".to_slice)
  put_ssh_string(io, Bytes.new(32, 7_u8))
  io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
  put_ssh_string(io, Bytes.empty)
  put_ssh_string(io, Bytes.new(160, 5_u8))
  io.to_slice
end

# The authorized_keys line for an embedded private key.
private def ssh_public_key(pem : String) : String
  wire = Age::SSH.parse_private_key(pem).public_wire
  "#{Age::SSH.wire_type(wire)} #{Age::Format.b64_encode(wire)}"
end

# Encrypts *plaintext* with the age CLI to the public key next to
# *private_key_path*, so the test decrypts a file this shard did not write.
private def age_encrypt_to(private_key_path : String, plaintext : String) : Bytes
  out_path = "#{private_key_path}.age"
  status = Process.run("age",
    args: ["-r", File.read("#{private_key_path}.pub").strip, "-o", out_path],
    input: IO::Memory.new(plaintext), output: Process::Redirect::Close, error: Process::Redirect::Close)
  raise "age CLI failed to encrypt" unless status.success?

  File.read(out_path).to_slice
end

# Wraps the file key to an RSA public key with e = 65537 and no size floor, the
# way an old age release would have for a 1024-bit key.
private class LegacyRsaRecipient < Age::Recipient
  def initialize(@modulus : Bytes, @tag : String)
  end

  def wrap(file_key : Bytes) : Age::Format::Stanza
    Age::Format::Stanza.new("ssh-rsa", [@tag],
      Age::RSA.oaep_encrypt(@modulus, Bytes[1, 0, 1], file_key, Age::SSH::RSA_INFO))
  end
end

# Generates a throwaway key in a fresh directory and yields the private key path.
private def with_ssh_keygen(type : String, bits : Int32?, passphrase : String, &)
  dir = File.join(Dir.tempdir, "age-ssh-#{Random::Secure.hex(8)}")
  Dir.mkdir(dir)
  path = File.join(dir, "id_#{type}")
  args = ["-t", type]
  args += ["-b", bits.to_s] if bits
  args += ["-N", passphrase, "-C", "age-test", "-f", path]
  status = Process.run("ssh-keygen", args: args,
    output: Process::Redirect::Close, error: Process::Redirect::Close)
  raise "ssh-keygen failed" unless status.success?

  begin
    yield path
  ensure
    FileUtils.rm_rf(dir)
  end
end

RSA_MODULUS_BODY = Bytes.new(256) { |i| i.zero? ? 0xC1_u8 : ((i * 7 + 3) & 0xff).to_u8 }

# A 1024-bit RSA key (e = 65537) from the same throwaway vector as
# spec/rsa_spec.cr, so the identity decryption path can be tested
# deterministically with a padded private exponent.
SSH_RSA_N_1024 = "e89a3e41d4217f7d1c6d77dee4d0453b78fb5524c8de60995e9892020100ce60" \
                 "6896a8a31a7af33484a9bfeb9aad6db8f8b7a863a41e4229cf14ba3c875142a3" \
                 "8172d2f60294629768730c2fb29df2760de97a85907edfa6c93f7100c690529c" \
                 "7c2d2893e353fbca80b2742b3a38bb6faa80b3c3f306b71a8908841b32ee06d9"
SSH_RSA_D_1024 = "22e0b60322eedef200a83d7833b1332066d4b100b209fe4c210e199ea94dd8a4" \
                 "462a8920e3e099c53f3b40e6f02b9f2f44442dc0bb243a6190869822695bfaf4" \
                 "c64d5e0a1e2b5ae07d85793162b5866ff8928d4e06f659b53b249369285a5a95" \
                 "efafaa70e0ce2597d2b8de9ac6c755366420c6e9526823e9ce1c8466ae295801"

private def rsa_mpint(bytes : Bytes) : Bytes
  io = IO::Memory.new
  io.write_bytes(bytes.size.to_u32, IO::ByteFormat::BigEndian)
  io.write(bytes)
  io.to_slice
end

private def rsa_wire(e : Bytes, n : Bytes, tail : Bytes = Bytes.empty) : Bytes
  io = IO::Memory.new
  io.write(rsa_mpint("ssh-rsa".to_slice))
  io.write(rsa_mpint(e))
  io.write(rsa_mpint(n))
  io.write(tail)
  io.to_slice
end

private def rsa_line(body : Bytes) : String
  "ssh-rsa #{Base64.strict_encode(body)}"
end

private def zero_padded(bytes : Bytes, zeros : Int32) : Bytes
  result = Bytes.new(bytes.size + zeros)
  bytes.copy_to(result + zeros)
  result
end

# Builds an unencrypted container from scratch, so the consistency checks can
# be tested without ssh-keygen.
private def handmade_container(public_blob : Bytes, private_blob : Bytes, kdf_options : Bytes = Bytes.empty) : String
  io = IO::Memory.new
  io.write(SSH_CONTAINER_MAGIC.to_slice)
  put_ssh_string(io, "none".to_slice)
  put_ssh_string(io, "none".to_slice)
  put_ssh_string(io, kdf_options)
  io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
  put_ssh_string(io, public_blob)
  put_ssh_string(io, private_blob)
  armor_container(io.to_slice)
end

private def padding_bytes(size : Int32) : Bytes
  Bytes.new(size) { |i| (i + 1).to_u8 }
end

# Private section of an ed25519 key with every field overridable.
private def ed25519_private_section(
  public_key : Bytes,
  private_key : Bytes,
  check2 : UInt32 = 0x01020304_u32,
  padding : Bytes = padding_bytes(3),
) : Bytes
  io = IO::Memory.new
  io.write_bytes(0x01020304_u32, IO::ByteFormat::BigEndian)
  io.write_bytes(check2, IO::ByteFormat::BigEndian)
  put_ssh_string(io, "ssh-ed25519".to_slice)
  put_ssh_string(io, public_key)
  put_ssh_string(io, private_key)
  put_ssh_string(io, "c".to_slice)
  io.write(padding)
  io.to_slice
end

private def rsa_private_section(modulus : Bytes, exponent : Bytes, private_exponent : Bytes? = nil) : Bytes
  io = IO::Memory.new
  io.write_bytes(7_u32, IO::ByteFormat::BigEndian)
  io.write_bytes(7_u32, IO::ByteFormat::BigEndian)
  put_ssh_string(io, "ssh-rsa".to_slice)
  put_ssh_string(io, modulus)
  put_ssh_string(io, exponent)
  put_ssh_string(io, private_exponent || Bytes.new(4, 1_u8))
  3.times { put_ssh_string(io, Bytes.new(4, 1_u8)) }
  put_ssh_string(io, "c".to_slice)
  io.write(padding_bytes(1))
  io.to_slice
end

describe Age::SSH do
  describe ".ed25519_to_x25519" do
    it "maps the Ed25519 base point to the X25519 base point" do
      base_point = Bytes.new(32) { |i| i.zero? ? 0x58_u8 : 0x66_u8 }
      converted = Age::SSH.ed25519_to_x25519(ssh_wire("ssh-ed25519", base_point))
      assert_equal Bytes.new(32) { |i| i.zero? ? 9_u8 : 0_u8 }, converted
    end
  end

  describe ".parse_public_key" do
    it "rejects a line that is not valid UTF-8 with Age::Error" do
      assert_raises(Age::Error) { Age::SSH.parse_public_key(String.new(Bytes[0x41, 0xff, 0xfe, 0x42])) }
    end

    it "accepts an authorized_keys line and a bare base64 body" do
      wire = ssh_wire("ssh-ed25519", Random::Secure.random_bytes(32))
      body = Age::Format.b64_encode(wire)
      assert_equal wire, Age::SSH.parse_public_key(body)
      assert_equal wire, Age::SSH.parse_public_key("ssh-ed25519 #{body} comment")
    end

    it "rejects unknown recipient types" do
      wire = ssh_wire("ssh-dss", Random::Secure.random_bytes(32))
      assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire)) }
    end

    it "rejects a truncated wire encoding" do
      wire = ssh_wire("ssh-ed25519", Random::Secure.random_bytes(32))
      assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire[0, wire.size - 4])) }
    end

    it "rejects a type token that disagrees with the key body" do
      wire = ssh_wire("ssh-ed25519", Random::Secure.random_bytes(32))
      assert_raises(Age::Error) { Age::SSH.parse_public_key("ssh-rsa #{Age::Format.b64_encode(wire)}") }
    end

    it "rejects a non-ed25519 key length" do
      wire = ssh_wire("ssh-ed25519", Random::Secure.random_bytes(16))
      assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire)) }
    end
  end

  describe "off-curve ssh-ed25519 keys" do
    it "refuses to wrap to a key whose y has no x on the curve" do
      bad = Bytes.new(32)
      bad[0] = 2_u8 # y = 2 is not on the curve
      line = "ssh-ed25519 #{Age::Format.b64_encode(ssh_wire("ssh-ed25519", bad))}"
      recipient = Age::SSH::Recipient.new(line)
      assert_raises(Age::Error) { recipient.wrap(Random::Secure.random_bytes(16)) }
      assert_raises(Age::Error) { Age.encrypt("hi".to_slice, recipient) }
    end
  end

  describe ".parse_private_key" do
    it "reads the type, public key and seed of an ed25519 key" do
      parsed = Age::SSH.parse_private_key(ED25519_PRIVATE_KEY)
      assert_equal "ssh-ed25519", parsed.type
      assert_equal "ssh-ed25519", Age::SSH.wire_type(parsed.public_wire)
      assert_equal 32, parsed.seed.size

      _, rest = Age::SSH.read_string(parsed.public_wire, 0)
      public_key, _ = Age::SSH.read_bytes(rest, 0)
      assert_equal 32, public_key.size
    end

    it "accepts a PEM body wrapped at any column" do
      # The armor rules only fix the markers, so the base64 body may break
      # anywhere, including every fifth character.
      encoded = Base64.strict_encode(openssh_blob(ED25519_PRIVATE_KEY))
      wrapped = String.build do |io|
        pos = 0
        while pos < encoded.size
          io.puts encoded[pos, Math.min(5, encoded.size - pos)]
          pos += 5
        end
      end

      pem = "#{SSH_BEGIN_MARKER}\n#{wrapped}#{SSH_END_MARKER}\n"
      assert_equal "ssh-ed25519", Age::SSH.parse_private_key(pem).type
    end

    it "accepts a PEM with no newlines at all" do
      one_line = ED25519_PRIVATE_KEY.gsub("\n", "")
      assert_equal "ssh-ed25519", Age::SSH.parse_private_key(one_line).type
    end

    it "rejects text that is not armored" do
      assert_raises(Age::Error) { Age::SSH.parse_private_key("not a private key") }
    end

    it "rejects a missing BEGIN or END marker" do
      blob = openssh_blob(ED25519_PRIVATE_KEY)
      assert_raises(Age::Error) { Age::SSH.parse_private_key(armor_container(blob).sub(SSH_BEGIN_MARKER, "")) }
      assert_raises(Age::Error) { Age::SSH.parse_private_key(armor_container(blob).sub(SSH_END_MARKER, "")) }
    end

    it "rejects a corrupt base64 body" do
      corrupt = ED25519_PRIVATE_KEY.sub("b3BlbnNzaC1rZXktdjE", "b3BlbnNzaC1rZXktdjE!")
      assert_raises(Age::Error) { Age::SSH.parse_private_key(corrupt) }
    end

    it "rejects a truncated container" do
      blob = openssh_blob(ED25519_PRIVATE_KEY)
      assert_raises(Age::Error) { Age::SSH.parse_private_key(armor_container(blob[0, blob.size - 20])) }
      assert_raises(Age::Error) { Age::SSH.parse_private_key(armor_container(blob[0, 50])) }
    end

    it "rejects a container with a broken magic string" do
      blob = openssh_blob(ED25519_PRIVATE_KEY).dup
      blob[0] = 0_u8
      error = assert_raises(Age::Error) { Age::SSH.parse_private_key(armor_container(blob)) }
      assert_match(/magic/, error.message.to_s)
    end

    it "rejects a container that does not hold exactly one key" do
      pem = armor_container(rebuild_container(ED25519_PRIVATE_KEY, count: 2_u32))
      error = assert_raises(Age::Error) { Age::SSH.parse_private_key(pem) }
      assert_match(/exactly one key/, error.message.to_s)
    end

    it "rejects mismatched check bytes" do
      _, _, private_blob = openssh_parts(ED25519_PRIVATE_KEY)
      corrupt = private_blob.dup
      corrupt[0] = (corrupt[0] ^ 0xFF_u8).to_u8!
      pem = armor_container(rebuild_container(ED25519_PRIVATE_KEY, private_blob: corrupt))
      error = assert_raises(Age::Error) { Age::SSH.parse_private_key(pem) }
      assert_match(/check bytes/, error.message.to_s)
    end

    it "rejects a private key whose type disagrees with its public key" do
      pem = armor_container(rebuild_container(
        ED25519_PRIVATE_KEY, public_blob: ssh_wire("ssh-dss", Bytes.new(32))))
      error = assert_raises(Age::Error) { Age::SSH.parse_private_key(pem) }
      assert_match(/does not match/, error.message.to_s)
    end

    it "rejects an unsupported key type" do
      io = IO::Memory.new
      io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
      put_ssh_string(io, "ssh-dss".to_slice)
      put_ssh_string(io, Bytes.new(32, 1_u8))

      pem = armor_container(rebuild_container(
        ED25519_PRIVATE_KEY,
        public_blob: ssh_wire("ssh-dss", Bytes.new(32)),
        private_blob: io.to_slice))
      error = assert_raises(Age::Error) { Age::SSH.parse_private_key(pem) }
      assert_match(/Unsupported SSH private key type/, error.message.to_s)
    end

    it "accepts a handmade ed25519 container" do
      pk = Bytes.new(32) { |i| (i + 9).to_u8 }
      blob = ed25519_private_section(pk, pk + pk)
      parsed = Age::SSH.parse_private_key(handmade_container(ssh_wire("ssh-ed25519", pk), blob))
      assert_equal "ssh-ed25519", parsed.type
    end

    it "rejects differing check integers in a handmade container" do
      pk = Bytes.new(32, 5_u8)
      blob = ed25519_private_section(pk, pk + pk, check2: 0x01020305_u32)
      error = assert_raises(Age::Error) do
        Age::SSH.parse_private_key(handmade_container(ssh_wire("ssh-ed25519", pk), blob))
      end
      assert_match(/check bytes/, error.message.to_s)
    end

    it "accepts padding longer than one block, as x/crypto/ssh does" do
      pk = Bytes.new(32, 5_u8)
      wire = ssh_wire("ssh-ed25519", pk)
      blob = ed25519_private_section(pk, pk + pk, padding: padding_bytes(15))
      Age::SSH.parse_private_key(handmade_container(wire, blob))
    end

    it "rejects padding that is not 1, 2, 3, ..." do
      pk = Bytes.new(32, 5_u8)
      wire = ssh_wire("ssh-ed25519", pk)
      [Bytes[1, 2, 4], Bytes[0, 0, 0]].each do |padding|
        blob = ed25519_private_section(pk, pk + pk, padding: padding)
        error = assert_raises(Age::Error) { Age::SSH.parse_private_key(handmade_container(wire, blob)) }
        assert_match(/padding/, error.message.to_s)
      end
    end

    it "rejects non-empty kdfoptions on an unencrypted key" do
      pk = Bytes.new(32, 5_u8)
      blob = ed25519_private_section(pk, pk + pk)
      error = assert_raises(Age::Error) do
        Age::SSH.parse_private_key(handmade_container(ssh_wire("ssh-ed25519", pk), blob, Bytes[1]))
      end
      assert_match(/KDF options/, error.message.to_s)
    end

    it "rejects an ed25519 public key that differs from the embedded one" do
      pk = Bytes.new(32, 5_u8)
      other = Bytes.new(32, 6_u8)
      blob = ed25519_private_section(pk, pk + pk)
      error = assert_raises(Age::Error) do
        Age::SSH.parse_private_key(handmade_container(ssh_wire("ssh-ed25519", other), blob))
      end
      assert_match(/do not match/, error.message.to_s)
    end

    it "rejects an ed25519 private key whose second half differs from the public key" do
      pk = Bytes.new(32, 5_u8)
      blob = ed25519_private_section(pk, pk + Bytes.new(32, 6_u8))
      error = assert_raises(Age::Error) do
        Age::SSH.parse_private_key(handmade_container(ssh_wire("ssh-ed25519", pk), blob))
      end
      assert_match(/do not match/, error.message.to_s)
    end

    it "rejects an RSA modulus that differs from the outer public key" do
      outer = rsa_wire(Bytes[1, 0, 1], zero_padded(RSA_MODULUS_BODY, 1))
      other_n = RSA_MODULUS_BODY.dup
      other_n[100] = (other_n[100] ^ 1_u8).to_u8!
      error = assert_raises(Age::Error) do
        Age::SSH.parse_private_key(handmade_container(outer, rsa_private_section(zero_padded(other_n, 1), Bytes[1, 0, 1])))
      end
      assert_match(/do not match/, error.message.to_s)
    end

    it "accepts an RSA container whose outer key has redundant leading zeros" do
      outer = rsa_wire(zero_padded(Bytes[1, 0, 1], 2), zero_padded(RSA_MODULUS_BODY, 2))
      blob = rsa_private_section(zero_padded(RSA_MODULUS_BODY, 1), Bytes[1, 0, 1])
      assert_equal "ssh-rsa", Age::SSH.parse_private_key(handmade_container(outer, blob)).type
    end

    it "rejects a passphrase-protected container" do
      error = assert_raises(Age::Error) do
        Age::SSH::Identity.new(armor_container(bcrypt_container))
      end
      assert_match(/passphrase/i, error.message.to_s)
    end
  end

  describe "SSH::Identity" do
    it "derives its X25519 key from SHA-512 of the seed, clamped like the ladder" do
      # The wrap side computes the recipient key with montgomery_from_ed25519;
      # the identity has to arrive at the same X25519 key from the seed, which
      # only holds if the seed hash and the clamp are both right.
      parsed = Age::SSH.parse_private_key(ED25519_PRIVATE_KEY)
      scalar = Age::SHA512.digest(parsed.seed)[0, 32]
      scalar[0] &= 248_u8
      scalar[31] &= 127_u8
      scalar[31] |= 64_u8

      converted = Age::SSH.ed25519_to_x25519(parsed.public_wire)
      assert_equal Age::X25519.public_from_private(scalar).hexstring, converted.hexstring
    end

    it "decrypts a file encrypted to its ssh-ed25519 recipient" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      recipient = Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY))
      plaintext = "ssh identity round trip: 0123456789\n"

      ciphertext = Age.encrypt(plaintext, [recipient])
      assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
    end

    it "decrypts its stanza in a header shared with an X25519 recipient" do
      ssh_identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      keypair = Age.keygen
      plaintext = "mixed recipients\n"

      ciphertext = Age.encrypt(plaintext, [
        Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY)),
        Age::X25519Recipient.new(keypair.public_key),
      ])

      assert_equal plaintext, Age.decrypt_string(ciphertext, ssh_identity)
      assert_equal plaintext, Age.decrypt_string(ciphertext, keypair)
    end

    it "skips an ssh-ed25519 stanza for another key and matches its own" do
      ours = Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY))
      other = Age::SSH::Recipient.new(ssh_public_key(OTHER_ED25519_PRIVATE_KEY))
      plaintext = "second stanza\n"

      ciphertext = Age.encrypt(plaintext, [other, ours])
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
    end

    it "finds its stanza after an X25519 stanza in the header" do
      keypair = Age.keygen
      plaintext = "after an X25519 stanza\n"

      ciphertext = Age.encrypt(plaintext, [
        Age::X25519Recipient.new(keypair.public_key),
        Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY)),
      ])

      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
    end

    it "returns nil for a header addressed to another ssh-ed25519 key" do
      ciphertext = Age.encrypt("not for you", [
        Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY)),
      ])
      header, _ = Age::Format.split(ciphertext)
      stanzas, _, _ = Age::Format.parse_header(header)

      other = Age::SSH::Identity.new(OTHER_ED25519_PRIVATE_KEY)
      assert_nil other.unwrap(stanzas)
    end

    it "reports no match through Age.decrypt for another key" do
      ciphertext = Age.encrypt("not for you", [
        Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY)),
      ])

      error = assert_raises(Age::Error) do
        Age.decrypt(ciphertext, Age::SSH::Identity.new(OTHER_ED25519_PRIVATE_KEY))
      end
      assert_match(/No matching SSH recipient/, error.message.to_s)
    end

    it "treats a corrupted body whose tag matches as not ours" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      recipient = Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY))
      stanza = recipient.wrap(Random::Secure.random_bytes(Age::FILE_KEY_SIZE))

      body = stanza.body.dup
      body[0] = (body[0] ^ 1_u8).to_u8!
      corrupted = Age::Format::Stanza.new(stanza.type, stanza.args, body)

      assert_nil identity.unwrap([corrupted])
    end

    it "ignores a stanza of another ssh type" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      stanza = Age::Format::Stanza.new("ssh-rsa", ["AAAA"], Bytes.new(96))
      assert_nil identity.unwrap([stanza])
    end

    it "raises for an ssh-ed25519 stanza with the wrong argument count" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      stanza = Age::Format::Stanza.new("ssh-ed25519", ["AAAA"], Bytes.new(32))
      assert_raises(Age::Error) { identity.unwrap([stanza]) }
    end

    it "raises for an ephemeral key of the wrong length" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      tag = Age::Format.b64_encode(Random::Secure.random_bytes(4))
      ephemeral = Age::Format.b64_encode(Bytes.new(31, 1_u8))
      stanza = Age::Format::Stanza.new("ssh-ed25519", [tag, ephemeral], Bytes.new(32))
      assert_raises(Age::Error) { identity.unwrap([stanza]) }
    end

    it "skips a malformed tag and a wrong-size body, then finds the valid stanza" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      recipient = Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY))
      wire = Age::SSH.parse_private_key(ED25519_PRIVATE_KEY).public_wire
      ephemeral = Age::Format.b64_encode(Bytes.new(32, 1_u8))
      file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
      valid = recipient.wrap(file_key)

      bad_tags = [
        "AAAAAA==",                                 # non-canonical (padded)
        "!!!!",                                     # not base64
        Age::Format.b64_encode(Bytes.new(3, 1_u8)), # wrong length
      ]
      bad_tags.each do |tag|
        junk = Age::Format::Stanza.new("ssh-ed25519", [tag, ephemeral], Bytes.new(32))
        assert_equal file_key, identity.unwrap([junk, valid])
        assert_nil identity.unwrap([junk])
      end

      # A padded form of the real tag is not the canonical string either.
      padded = Age::Format::Stanza.new("ssh-ed25519",
        [Base64.strict_encode(Base64.decode(Age::SSH.tag(wire))), ephemeral], valid.body)
      assert_equal file_key, identity.unwrap([padded, valid])

      [0, 10, 15, 16, 40].each do |size|
        short = Age::Format::Stanza.new("ssh-ed25519",
          [Age::SSH.tag(wire), ephemeral], Random::Secure.random_bytes(size))
        assert_equal file_key, identity.unwrap([short, valid])
        assert_nil identity.unwrap([short])
      end
    end

    it "decrypts through Age.decrypt past malformed-tag and wrong-size stanzas" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      recipient = Age::SSH::Recipient.new(ssh_public_key(ED25519_PRIVATE_KEY))
      wire = Age::SSH.parse_private_key(ED25519_PRIVATE_KEY).public_wire
      ephemeral = Age::Format.b64_encode(Bytes.new(32, 1_u8))

      junk = [
        Age::StanzaRecipient.new("ssh-ed25519", ["!!!!", ephemeral], Bytes.new(32)),
        Age::StanzaRecipient.new("ssh-ed25519", ["AAAAAA==", ephemeral], Bytes.new(32)),
        Age::StanzaRecipient.new("ssh-ed25519", [Age::SSH.tag(wire), ephemeral], Random::Secure.random_bytes(10)),
        Age::StanzaRecipient.new("ssh-ed25519", [Age::SSH.tag(wire), ephemeral], Random::Secure.random_bytes(40)),
      ] of Age::Recipient
      ciphertext = Age.encrypt("hello", junk + [recipient] of Age::Recipient)
      assert_equal "hello", Age.decrypt_string(ciphertext, identity)
    end

    it "still raises for a malformed ephemeral share even when the tag does not match" do
      identity = Age::SSH::Identity.new(ED25519_PRIVATE_KEY)
      stanza = Age::Format::Stanza.new("ssh-ed25519", ["!!!!", "!!!!"], Bytes.new(32))
      assert_raises(Age::Error) { identity.unwrap([stanza]) }
    end
  end

  describe "age CLI interop" do
    it "decrypts an age CLI file addressed to an ssh-ed25519 key" do
      skip_cli "age CLI or ssh-keygen not installed" unless Process.find_executable("age") && Process.find_executable("ssh-keygen")

      with_ssh_keygen("ed25519", nil, "") do |path|
        plaintext = "age CLI ssh-ed25519 to SSH::Identity\n"
        ciphertext = age_encrypt_to(path, plaintext)

        identity = Age::SSH::Identity.new(File.read(path))
        assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
      end
    end

    it "decrypts an age CLI file addressed to an ssh-rsa key" do
      skip_cli "age CLI or ssh-keygen not installed" unless Process.find_executable("age") && Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        plaintext = "age CLI ssh-rsa to SSH::Identity\n"
        ciphertext = age_encrypt_to(path, plaintext)

        identity = Age::SSH::Identity.new(File.read(path))
        assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
      end
    end

    it "round-trips an ssh-rsa header through SSH::Identity" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        recipient = Age::SSH::Recipient.new(File.read("#{path}.pub"))
        identity = Age::SSH::Identity.new(File.read(path))
        plaintext = "ssh-rsa round trip\n"

        ciphertext = Age.encrypt(plaintext, [recipient])
        assert_equal plaintext, Age.decrypt_string(ciphertext, identity)
      end
    end

    it "raises for a passphrase-protected key" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("ed25519", nil, "correct horse") do |path|
        error = assert_raises(Age::Error) { Age::SSH::Identity.new(File.read(path)) }
        assert_match(/passphrase/i, error.message.to_s)
      end
    end

    it "rejects an RSA key below the decryption floor" do
      outer = rsa_wire(Bytes[1, 0, 1], zero_padded(RSA_MODULUS_BODY[0, 96], 1))
      blob = rsa_private_section(zero_padded(RSA_MODULUS_BODY[0, 96], 1), Bytes[1, 0, 1])
      error = assert_raises(Age::Error) { Age::SSH::Identity.new(handmade_container(outer, blob)) }
      assert_match(/too small/, error.message.to_s)
    end

    it "decrypts with an ssh-rsa private exponent carrying redundant leading zeros" do
      modulus = SSH_RSA_N_1024.hexbytes
      outer = rsa_wire(Bytes[1, 0, 1], zero_padded(modulus, 1))
      blob = rsa_private_section(
        zero_padded(modulus, 1), Bytes[1, 0, 1], zero_padded(SSH_RSA_D_1024.hexbytes, 4))
      identity = Age::SSH::Identity.new(handmade_container(outer, blob))

      file_key = Bytes.new(16) { |i| (i + 1).to_u8 }
      ciphertext = Age::RSA.oaep_encrypt(modulus, Bytes[1, 0, 1], file_key, Age::SSH::RSA_INFO)
      tag = Age::SSH.tag(Age::SSH.canonical_rsa_wire(outer))
      stanza = Age::Format::Stanza.new("ssh-rsa", [tag], ciphertext)

      assert_equal file_key, identity.unwrap([stanza])
    end
  end

  describe "ssh-rsa stanza matching" do
    it "skips a colliding stanza with a garbage body and finds the real one" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        recipient = Age::SSH::Recipient.new(File.read("#{path}.pub"))
        identity = Age::SSH::Identity.new(File.read(path))
        real_tag = Age::SSH.tag(Age::SSH.canonical_rsa_wire(Age::SSH.parse_public_key(File.read("#{path}.pub"))))
        garbage = Age::StanzaRecipient.new("ssh-rsa", [real_tag], Random::Secure.random_bytes(256))
        short = Age::StanzaRecipient.new("ssh-rsa", [real_tag], Random::Secure.random_bytes(10))

        ciphertext = Age.encrypt("collision", [garbage, short, recipient] of Age::Recipient)
        assert_equal "collision", Age.decrypt_string(ciphertext, identity)
      end
    end

    it "reports no match when the only stanza with a matching tag does not decrypt" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        identity = Age::SSH::Identity.new(File.read(path))
        real_tag = Age::SSH.tag(Age::SSH.canonical_rsa_wire(Age::SSH.parse_public_key(File.read("#{path}.pub"))))
        garbage = Age::StanzaRecipient.new("ssh-rsa", [real_tag], Random::Secure.random_bytes(256))

        ciphertext = Age.encrypt("collision", garbage)
        error = assert_raises(Age::Error) { Age.decrypt(ciphertext, identity) }
        assert_equal identity.no_match_message, error.message
      end
    end

    it "stops after a bounded number of matching stanzas that do not decrypt" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        identity = Age::SSH::Identity.new(File.read(path))
        recipient = Age::SSH::Recipient.new(File.read("#{path}.pub"))
        file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
        real = recipient.wrap(file_key)
        garbage = Age::Format::Stanza.new("ssh-rsa", real.args, Random::Secure.random_bytes(256))
        other = Age::Format::Stanza.new("ssh-rsa", ["AAAAAA"], Random::Secure.random_bytes(256))
        limit = Age::SSH::RSA_MAX_ATTEMPTS

        # Another key's stanzas cost nothing and do not count.
        few = Array.new(limit - 1, garbage) + Array.new(100, other) + [real]
        assert_equal file_key, identity.unwrap(few)

        started = Time.instant
        error = assert_raises(Age::Error) { identity.unwrap(Array.new(1000, garbage)) }
        assert_match(/Too many ssh-rsa stanzas/, error.message.to_s)
        assert started.elapsed < 5.seconds
      end
    end

    it "skips ssh-rsa stanzas with a malformed tag and finds the real one" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        recipient = Age::SSH::Recipient.new(File.read("#{path}.pub"))
        identity = Age::SSH::Identity.new(File.read(path))
        junk = ["AAAAAA==", "!!!!", Age::Format.b64_encode(Bytes.new(3, 1_u8))].map do |tag|
          Age::StanzaRecipient.new("ssh-rsa", [tag], Random::Secure.random_bytes(256)).as(Age::Recipient)
        end

        ciphertext = Age.encrypt("tags", junk + [recipient] of Age::Recipient)
        assert_equal "tags", Age.decrypt_string(ciphertext, identity)
      end
    end

    it "still raises for an ssh-rsa stanza with the wrong argument count" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 2048, "") do |path|
        identity = Age::SSH::Identity.new(File.read(path))
        stanza = Age::Format::Stanza.new("ssh-rsa", ["AAAAAA", "AAAAAA"], Bytes.new(256))
        assert_raises(Age::Error) { identity.unwrap([stanza]) }
      end
    end

    it "decrypts with a 1024-bit key but the recipient refuses to encrypt to it" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")

      with_ssh_keygen("rsa", 1024, "") do |path|
        error = assert_raises(Age::Error) { Age::SSH::Recipient.new(File.read("#{path}.pub")).wrap(Bytes.new(16)) }
        assert_match(/too small/, error.message.to_s)

        parsed = Age::SSH.parse_private_key(File.read(path))
        wire = Age::SSH.canonical_rsa_wire(Age::SSH.parse_public_key(File.read("#{path}.pub")))
        legacy = LegacyRsaRecipient.new(parsed.modulus, Age::SSH.tag(wire))
        ciphertext = Age.encrypt("legacy 1024", legacy)

        identity = Age::SSH::Identity.new(File.read(path))
        assert_equal "legacy 1024", Age.decrypt_string(ciphertext, identity)
      end
    end
  end

  describe ".parse_public_key for ssh-rsa" do
    it "keeps a canonical key's wire bytes unchanged" do
      canonical = rsa_wire(Bytes[1, 0, 1], zero_padded(RSA_MODULUS_BODY, 1))
      assert_equal canonical, Age::SSH.parse_public_key(rsa_line(canonical))
    end

    it "rejects trailing data after the modulus" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[1, 0, 1], zero_padded(RSA_MODULUS_BODY, 1), Bytes[0, 0])))
      end
    end

    it "re-serialises redundant leading zeros so the tag matches the canonical key" do
      canonical = rsa_wire(Bytes[1, 0, 1], zero_padded(RSA_MODULUS_BODY, 1))
      padded = rsa_wire(Bytes[0, 0, 1, 0, 1], zero_padded(RSA_MODULUS_BODY, 3))
      parsed = Age::SSH.parse_public_key(rsa_line(padded))
      assert_equal canonical, parsed
      assert_equal Age::SSH.tag(canonical), Age::SSH.tag(parsed)
    end

    it "rejects a zero or negative modulus" do
      assert_raises(Age::Error) { Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[1, 0, 1], Bytes.empty))) }
      assert_raises(Age::Error) { Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[1, 0, 1], RSA_MODULUS_BODY))) }
    end
  end

  describe "key validation" do
    it "rejects a public exponent of zero" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[0], zero_padded(RSA_MODULUS_BODY, 1))))
      end
    end

    it "rejects a public exponent of one" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[1], zero_padded(RSA_MODULUS_BODY, 1))))
      end
    end

    it "rejects a public exponent of two" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[2], zero_padded(RSA_MODULUS_BODY, 1))))
      end
    end

    it "rejects an even public exponent" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[1, 0, 0], zero_padded(RSA_MODULUS_BODY, 1))))
      end
    end

    it "rejects an oversized public exponent" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[1, 0, 0, 0], zero_padded(RSA_MODULUS_BODY, 1))))
      end
    end

    it "rejects an invalid exponent hidden behind redundant leading zeros" do
      assert_raises(Age::Error) do
        Age::SSH.parse_public_key(rsa_line(rsa_wire(Bytes[0, 0, 1], zero_padded(RSA_MODULUS_BODY, 1))))
      end
    end

    it "accepts an odd exponent at the 24-bit ceiling" do
      wire = rsa_wire(Bytes[0, 0xff, 0xff, 0xff], zero_padded(RSA_MODULUS_BODY, 1))
      assert_equal wire, Age::SSH.parse_public_key(rsa_line(wire))
    end

    it "refuses to wrap to an ssh-rsa key with e = 1" do
      line = rsa_line(rsa_wire(Bytes[1], zero_padded(RSA_MODULUS_BODY, 1)))
      assert_raises(Age::Error) { Age::SSH.wrap(line, Bytes.new(16)) }
      assert_raises(Age::Error) { Age::SSH::Recipient.new(line) }
    end

    it "rejects a private key whose embedded public exponent is invalid" do
      outer = rsa_wire(Bytes[1, 0, 1], zero_padded(RSA_MODULUS_BODY, 1))
      blob = rsa_private_section(zero_padded(RSA_MODULUS_BODY, 1), Bytes[1])
      error = assert_raises(Age::Error) do
        Age::SSH.parse_private_key(handmade_container(outer, blob))
      end
      assert_match(/exponent/, error.message.to_s)
    end

    it "scrubs terminal escapes out of an unsupported recipient type" do
      wire = ssh_wire("ssh-dss\x1b[31m", Bytes.new(32))
      error = assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire)) }
      refute_match(/[\x00-\x1f\x7f]/, error.message.to_s)
      assert error.message.to_s.includes?("ssh-dss")
    end

    it "scrubs invalid UTF-8 out of an unsupported recipient type" do
      wire = ssh_wire("ssh-\xff-dss", Bytes.new(32))
      error = assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire)) }
      assert error.message.to_s.valid_encoding?
      assert error.message.to_s.includes?('\uFFFD')
    end

    it "caps the length of an interpolated key type" do
      wire = ssh_wire("x" * 500, Bytes.new(32))
      error = assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire)) }
      assert error.message.to_s.ends_with?("...")
      assert error.message.to_s.size < 100
    end

    it "scrubs terminal escapes out of the cipher and KDF names" do
      io = IO::Memory.new
      io.write(SSH_CONTAINER_MAGIC.to_slice)
      put_ssh_string(io, "aes256-\x1b[31mctr".to_slice)
      put_ssh_string(io, "bc\x00rypt".to_slice)
      put_ssh_string(io, Bytes.empty)
      io.write_bytes(1_u32, IO::ByteFormat::BigEndian)
      put_ssh_string(io, Bytes.empty)
      put_ssh_string(io, Bytes.empty)
      error = assert_raises(Age::Error) { Age::SSH.parse_private_key(armor_container(io.to_slice)) }
      refute_match(/[\x00-\x1f\x7f]/, error.message.to_s)
      assert error.message.to_s.includes?("aes256-")
    end
  end

  describe ".wrap_ed25519" do
    it "produces ciphertext the age CLI decrypts" do
      skip_cli "age CLI or ssh-keygen not installed" unless Process.find_executable("age") && Process.find_executable("ssh-keygen")

      dir = File.join(Dir.tempdir, "age-ssh-#{Random::Secure.hex(8)}")
      Dir.mkdir(dir)
      begin
        path = File.join(dir, "id_ed25519")
        status = Process.run("ssh-keygen", args: ["-t", "ed25519", "-N", "", "-C", "age-test", "-f", path],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "ssh-keygen failed"
        public_key = File.read("#{path}.pub").strip

        file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
        stanza = Age::SSH.wrap_ed25519(public_key, file_key)
        assert_equal "ssh-ed25519", stanza.type
        assert_equal 2, stanza.args.size

        plaintext = "ssh recipient interop: 0123456789\n"
        sealed = IO::Memory.new
        sealed.write(Age::Format.write_header([stanza], file_key).to_slice)
        Age::Stream.encrypt(file_key, IO::Memory.new(plaintext), sealed)

        ok, recovered = run_age_cli(["-d", "-i", path], sealed.to_slice)
        assert ok, "age CLI failed to decrypt our ssh-ed25519 ciphertext"
        assert_equal plaintext, String.new(recovered)
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "produces ssh-rsa ciphertext the age CLI decrypts" do
      skip_cli "age CLI or ssh-keygen not installed" unless Process.find_executable("age") && Process.find_executable("ssh-keygen")

      dir = File.join(Dir.tempdir, "age-ssh-rsa-#{Random::Secure.hex(8)}")
      Dir.mkdir(dir)
      begin
        path = File.join(dir, "id_rsa")
        status = Process.run("ssh-keygen", args: ["-t", "rsa", "-b", "2048", "-N", "", "-C", "age-test", "-f", path],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "ssh-keygen failed"
        public_key = File.read("#{path}.pub").strip

        file_key = Random::Secure.random_bytes(Age::FILE_KEY_SIZE)
        stanza = Age::SSH.wrap(public_key, file_key)
        assert_equal "ssh-rsa", stanza.type
        assert_equal 1, stanza.args.size

        plaintext = "ssh-rsa recipient interop: 0123456789\n"
        sealed = IO::Memory.new
        sealed.write(Age::Format.write_header([stanza], file_key).to_slice)
        Age::Stream.encrypt(file_key, IO::Memory.new(plaintext), sealed)

        ok, recovered = run_age_cli(["-d", "-i", path], sealed.to_slice)
        assert ok, "age CLI failed to decrypt our ssh-rsa ciphertext"
        assert_equal plaintext, String.new(recovered)
      ensure
        FileUtils.rm_rf(dir)
      end
    end
  end
end
