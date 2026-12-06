require "./support/minitest_helper"
require "../src/age/ssh"
require "file_utils"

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

describe Age::SSH do
  describe ".ed25519_to_x25519" do
    it "maps the Ed25519 base point to the X25519 base point" do
      base_point = Bytes.new(32) { |i| i.zero? ? 0x58_u8 : 0x66_u8 }
      converted = Age::SSH.ed25519_to_x25519(ssh_wire("ssh-ed25519", base_point))
      assert_equal Bytes.new(32) { |i| i.zero? ? 9_u8 : 0_u8 }, converted
    end
  end

  describe ".parse_public_key" do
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

    it "rejects a non-ed25519 key length" do
      wire = ssh_wire("ssh-ed25519", Random::Secure.random_bytes(16))
      assert_raises(Age::Error) { Age::SSH.parse_public_key(Age::Format.b64_encode(wire)) }
    end
  end

  describe ".wrap_ed25519" do
    it "produces ciphertext the age CLI decrypts" do
      skip "age CLI or ssh-keygen not installed" unless Process.find_executable("age") && Process.find_executable("ssh-keygen")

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
      skip "age CLI or ssh-keygen not installed" unless Process.find_executable("age") && Process.find_executable("ssh-keygen")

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
