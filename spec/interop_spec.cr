require "./support/minitest_helper"

TESTDATA = File.join(__DIR__, "testdata")

PLAINTEXT = "crystal writer interop fixture: 0123456789\n"

AGE_CLI = Process.find_executable("age")

private def read_identity(name : String) : Age::SecretKey
  key_data = File.read(File.join(TESTDATA, name))
  key_line = key_data.lines.find(&.starts_with?("AGE-SECRET-KEY-")) || raise "#{name} has no AGE-SECRET-KEY- line"
  Age::SecretKey.new(key_line.strip)
end

private def read_ciphertext(name : String) : Bytes
  File.read(File.join(TESTDATA, name)).to_slice
end

private def run_age_cli(args : Array(String), input : Bytes) : {Bool, Bytes}
  cli = AGE_CLI || raise "age CLI not installed"
  captured = IO::Memory.new
  status = Process.run(cli, args: args, input: IO::Memory.new(input), output: captured, error: Process::Redirect::Close)
  {status.success?, captured.to_slice.dup}
end

describe "age interop" do
  it "decrypts a Go age-encrypted file" do
    # Pre-recorded test vector encrypted by Go's age CLI v1.2.1
    assert_equal "test plaintext for interop verification", Age.decrypt_string(read_ciphertext("go_test.age"), read_identity("go_test.key"))
  end

  it "decrypts a file written by this shard" do
    assert_equal PLAINTEXT, Age.decrypt_string(read_ciphertext("crystal_test.age"), read_identity("crystal_test.key"))
  end

  it "skips stanzas for other recipients" do
    # Written by the age CLI for two X25519 recipients, the second one being
    # multi_test.key, so the first stanza must be rejected and skipped.
    assert_equal PLAINTEXT, Age.decrypt_string(read_ciphertext("multi_test.age"), read_identity("multi_test.key"))
  end

  it "skips stanzas of unknown type" do
    # Written by the age CLI with an ssh-ed25519 recipient first and an X25519
    # recipient second, exercising the parser on a 2-argument foreign stanza.
    assert_equal PLAINTEXT, Age.decrypt_string(read_ciphertext("ssh_test.age"), read_identity("crystal_test.key"))
  end

  describe "live age CLI" do
    it "writes ciphertext the age CLI decrypts" do
      skip_cli "age CLI not installed" unless AGE_CLI
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(200_000)

      File.tempfile("age-identity") do |file|
        file.print(keypair.secret_key.value)
        file.flush
        ok, recovered = run_age_cli(["-d", "-i", file.path], Age.encrypt(plaintext, keypair.public_key))
        assert ok, "age failed to decrypt our ciphertext"
        assert_equal plaintext.hexstring, recovered.hexstring
      end
    end

    it "decrypts ciphertext the age CLI writes" do
      skip_cli "age CLI not installed" unless AGE_CLI
      keypair = Age.keygen
      plaintext = Random::Secure.random_bytes(65_537)

      ok, sealed = run_age_cli(["-e", "-r", keypair.public_key.value], plaintext)
      assert ok, "age failed to encrypt"
      assert_equal plaintext.hexstring, Age.decrypt(sealed, keypair.secret_key).hexstring
    end
  end
end
