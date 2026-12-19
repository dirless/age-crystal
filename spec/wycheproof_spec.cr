require "./support/minitest_helper"

# Project Wycheproof: vectors built to hit the arithmetic and validation edge
# cases (twist points, carry boundaries, malformed padding) that round trips and
# the RFC examples miss. See spec/testdata/wycheproof.md for the source.

private WYCHEPROOF = File.read_lines(File.join(__DIR__, "testdata", "wycheproof.txt"))
  .reject(&.starts_with?('#')).map(&.split(' '))

private def hex(field : String) : Bytes
  field == "-" ? Bytes.empty : field.hexbytes
end

# Runs every line of one kind and returns a description of each wrong outcome.
# V must give the expected bytes, I must raise Age::Error, and A may do either.
private def wycheproof_failures(kind : String, count : Int32, expected : Int32, & : Array(String) -> Bytes) : Array(String)
  lines = WYCHEPROOF.select { |fields| fields[0] == kind }
  return ["expected #{count} vectors, found #{lines.size}"] unless lines.size == count
  lines.compact_map do |fields|
    result = begin
      yield fields
    rescue Age::Error
      nil
    end
    correct = case fields[2]
              when "V" then result == hex(fields[expected])
              when "I" then result.nil?
              else          result.nil? || result == hex(fields[expected])
              end
    "#{kind} #{fields[1]} (#{fields[2]}): got #{result.try(&.hexstring) || "Age::Error"}" unless correct
  end
end

describe "Project Wycheproof" do
  it "agrees on X25519" do
    failures = wycheproof_failures("x25519", 518, expected: 5) do |f|
      Age::X25519.shared_secret(hex(f[3]), hex(f[4]))
    end
    assert_equal [] of String, failures
  end

  it "agrees on opening ChaCha20-Poly1305" do
    failures = wycheproof_failures("chacha20poly1305", 54, expected: 5) do |f|
      Age::ChaCha20Poly1305.decrypt(hex(f[3]), hex(f[4]), hex(f[6]))
    end
    assert_equal [] of String, failures
  end

  it "agrees on sealing ChaCha20-Poly1305" do
    sealed = 0
    WYCHEPROOF.each do |f|
      next unless f[0] == "chacha20poly1305" && f[2] == "V"
      assert_equal hex(f[6]), Age::ChaCha20Poly1305.encrypt(hex(f[3]), hex(f[4]), hex(f[5]))
      sealed += 1
    end
    assert_equal 45, sealed
  end

  it "agrees on P-256 ECDH, including points off the curve" do
    failures = wycheproof_failures("p256", 355, expected: 5) do |f|
      Age::P256.shared_secret(hex(f[3]), hex(f[4]))
    end
    assert_equal [] of String, failures
  end

  it "agrees on HKDF-SHA256" do
    assert_equal 80, WYCHEPROOF.count { |f| f[0] == "hkdf" && f[2] == "V" }
    WYCHEPROOF.each do |f|
      next unless f[0] == "hkdf" && f[2] == "V"
      assert_equal hex(f[7]), Age::HKDF.sha256(hex(f[3]), hex(f[4]), hex(f[5]), f[6].to_i)
    end
  end

  # The plain private exponent takes about 13 s in a debug build, so it is left
  # to the AGE_SLOW_TESTS run; the CRT path is the one real keys take.
  it "agrees on RSA-OAEP" do
    key = WYCHEPROOF.find { |f| f[0] == "rsakey" } || flunk("no RSA key")
    crt = Age::RSA::CrtParameters.new(hex(key[3]), hex(key[4]), hex(key[5]))
    hints = [crt] of Age::RSA::CrtParameters?
    hints << nil if ENV["AGE_SLOW_TESTS"]?
    hints.each do |hint|
      failures = wycheproof_failures("rsa", 37, expected: 4) do |f|
        Age::RSA.oaep_decrypt(hex(key[1]), hex(key[2]), hex(f[5]), String.new(hex(f[3])), hint)
      end
      assert_equal [] of String, failures
    end
  end
end
