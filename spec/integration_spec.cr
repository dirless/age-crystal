require "./support/minitest_helper"
require "file_utils"

TESTDATA_DIR = File.join(__DIR__, "testdata")
PASSPHRASE   = "age-crystal-test"

private def run_age(args : Array(String), input : Bytes) : {Bool, Bytes}
  cli = Process.find_executable("age") || raise "age CLI not installed"
  captured = IO::Memory.new
  status = Process.run(cli, args: args, input: IO::Memory.new(input), output: captured, error: Process::Redirect::Close)
  {status.success?, captured.to_slice.dup}
end

describe "public API integration" do
  describe "ASCII armor" do
    it "round-trips armored bytes and detects them on decrypt" do
      keypair = Age.keygen
      armored = Age.encrypt("armored payload", keypair.public_key, armor: true)

      assert String.new(armored).starts_with?(Age::Armor::BEGIN_MARKER)
      assert String.new(armored).ends_with?("#{Age::Armor::END_MARKER}\n")
      assert_equal "armored payload", Age.decrypt_string(armored, keypair.secret_key)
    end

    it "streams armored output without buffering the payload" do
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(200_000)
      sealed = IO::Memory.new

      Age.encrypt(IO::Memory.new(plaintext), sealed, keypair.public_key, armor: true)
      recovered = IO::Memory.new
      Age.decrypt(IO::Memory.new(sealed.to_slice), recovered, keypair.secret_key)

      assert_equal plaintext.hexstring, recovered.to_slice.hexstring
    end

    it "armors an empty payload" do
      keypair = Age.keygen
      armored = Age.encrypt(Bytes.empty, keypair.public_key, armor: true)
      assert_equal 0, Age.decrypt(armored, keypair.secret_key).size
    end

    it "decrypts armored output the age CLI writes" do
      skip_cli "age CLI not installed" unless Process.find_executable("age")
      keypair = Age.keygen
      plaintext = "cli armored interop\n"

      ok, sealed = run_age(["-a", "-e", "-r", keypair.public_key.value], plaintext.to_slice)
      assert ok, "age failed to encrypt"
      assert String.new(sealed).starts_with?(Age::Armor::BEGIN_MARKER)
      assert_equal plaintext, Age.decrypt_string(sealed, keypair.secret_key)
    end

    it "writes armor the age CLI decrypts" do
      skip_cli "age CLI not installed" unless Process.find_executable("age")
      keypair = Age.keygen
      plaintext = "armor written here\n"

      File.tempfile("age-identity") do |file|
        file.print(keypair.secret_key.value)
        file.flush
        ok, recovered = run_age(["-d", "-i", file.path], Age.encrypt(plaintext, keypair.public_key, armor: true))
        assert ok, "age failed to decrypt our armored output"
        assert_equal plaintext, String.new(recovered)
      end
    end
  end

  describe "passphrase encryption" do
    it "round-trips with a passphrase" do
      sealed = Age.encrypt("passphrase payload", PASSPHRASE, log_n: 10)
      assert_equal "passphrase payload", Age.decrypt_string(sealed, PASSPHRASE)
    end

    it "round-trips with armor and a streamed payload" do
      plaintext = Random::Secure.random_bytes(150_000)
      sealed = IO::Memory.new

      Age.encrypt(IO::Memory.new(plaintext), sealed, PASSPHRASE, armor: true, log_n: 10)
      recovered = IO::Memory.new
      Age.decrypt(IO::Memory.new(sealed.to_slice), recovered, PASSPHRASE)

      assert_equal plaintext.hexstring, recovered.to_slice.hexstring
    end

    it "rejects the wrong passphrase" do
      sealed = Age.encrypt("passphrase payload", PASSPHRASE, log_n: 10)
      assert_raises(Age::Error) { Age.decrypt(sealed, "wrong") }
    end

    it "decrypts the armored scrypt fixture written by the age CLI" do
      # The fixture uses the age CLI default work factor (logN 18), which costs
      # seconds in a debug build, so it follows the AGE_SLOW_TESTS convention.
      skip "set AGE_SLOW_TESTS=1" unless ENV["AGE_SLOW_TESTS"]?
      fixture = File.read(File.join(TESTDATA_DIR, "passphrase_test.age")).to_slice
      assert_equal "crystal writer interop fixture: 0123456789\n", Age.decrypt_string(fixture, PASSPHRASE)
    end

    it "refuses to mix a passphrase recipient with another recipient" do
      keypair = Age.keygen
      recipients = [Age::X25519Recipient.new(keypair.public_key), Age::ScryptRecipient.new(PASSPHRASE, 10)]
      assert_raises(Age::Error) { Age.encrypt("mixed", recipients) }
    end

    it "refuses a scrypt stanza mixed with other stanzas when decrypting" do
      file_key = Bytes.new(Age::FILE_KEY_SIZE)
      native = Age::X25519Recipient.new(Age.keygen.public_key).wrap(file_key)
      bogus = Age::Format::Stanza.new("scrypt", [Age::Format.b64_encode(Bytes.new(16)), "10"], Bytes.new(32))
      crafted = Age::Format.write_header([bogus, native], file_key)
      assert_raises(Age::Error) { Age.decrypt(crafted.to_slice, PASSPHRASE) }
    end
  end

  describe "multiple recipients" do
    it "encrypts to several public keys and decrypts with each identity" do
      first = Age.keygen
      second = Age.keygen
      third = Age.keygen

      sealed = Age.encrypt("shared payload", [first.public_key, second.public_key])
      assert_equal "shared payload", Age.decrypt_string(sealed, first.secret_key)
      assert_equal "shared payload", Age.decrypt_string(sealed, second.secret_key)
      assert_raises(Age::Error) { Age.decrypt(sealed, third.secret_key) }
    end

    it "mixes recipient types, skipping unknown stanzas on decrypt" do
      keypair = Age.keygen
      recipients = [
        Age::StanzaRecipient.new("example.com/enigma", ["v1"], Bytes.new(32)),
        Age::X25519Recipient.new(keypair.public_key),
      ]

      sealed = Age.encrypt("plugin mix", recipients)
      header = String.new(sealed)
      assert header.includes?("-> example.com/enigma v1")
      assert_equal "plugin mix", Age.decrypt_string(sealed, keypair)
    end

    it "encrypts to an ssh recipient next to a native one" do
      skip_cli "ssh-keygen not installed" unless Process.find_executable("ssh-keygen")
      dir = File.join(Dir.tempdir, "age-api-ssh-#{Random::Secure.hex(8)}")
      Dir.mkdir(dir)
      begin
        path = File.join(dir, "id_ed25519")
        status = Process.run("ssh-keygen", args: ["-t", "ed25519", "-N", "", "-C", "api-test", "-f", path],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "ssh-keygen failed"

        keypair = Age.keygen
        recipients = [
          Age::SSH::Recipient.new(File.read("#{path}.pub").strip),
          Age::X25519Recipient.new(keypair.public_key),
        ]
        sealed = Age.encrypt("ssh and native", recipients)
        assert String.new(sealed).includes?("-> ssh-ed25519 ")
        assert_equal "ssh and native", Age.decrypt_string(sealed, keypair)
      ensure
        FileUtils.rm_rf(dir)
      end
    end
  end

  describe "streaming failures" do
    it "leaves an authenticated plaintext prefix in the output when a later chunk fails" do
      # STREAM writes each 64 KiB chunk as soon as it authenticates, so a file
      # corrupted near the end leaves a plaintext prefix in the output before
      # the error. That is inherent to constant-memory streaming (Go behaves the
      # same), and the README tells callers to discard the output on failure.
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(200_000)
      sealed = Age.encrypt(plaintext, keypair.public_key)
      sealed[sealed.size - 100] &+= 1

      output = IO::Memory.new
      assert_raises(Age::Error) { Age.decrypt(IO::Memory.new(sealed), output, keypair) }

      recovered = output.to_slice
      assert_equal 3 * Age::Stream::CHUNK_SIZE, recovered.size
      assert recovered.size < plaintext.size
      assert_equal plaintext[0, recovered.size].hexstring, recovered.hexstring
    end
  end
end
