require "./support/minitest_helper"

TESTDATA = File.join(__DIR__, "testdata")

describe "age interop" do
  it "decrypts a Go age-encrypted file" do
    # Pre-recorded test vector encrypted by Go's age CLI v1.2.1
    key_data = File.read(File.join(TESTDATA, "go_test.key"))
    key_line = key_data.lines.find(&.starts_with?("AGE-SECRET-KEY-"))
    flunk "testdata/go_test.key has no AGE-SECRET-KEY- line" unless key_line
    identity = Age::SecretKey.new(key_line.strip)

    ct = File.read(File.join(TESTDATA, "go_test.age")).to_slice
    plaintext = Age.decrypt_string(ct, identity)
    assert_equal "test plaintext for interop verification", plaintext
  end
end
