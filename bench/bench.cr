require "benchmark"
require "../src/age-crystal"

# Latency figures for the hot paths. Build with --release: the debug build is
# dominated by Crystal's overflow and bounds checks.
#
#   crystal build --release -o /tmp/age-bench bench/bench.cr && /tmp/age-bench

private def measure(label : String, iterations : Int32, &)
  yield
  best = Float64::MAX
  3.times do
    seconds = Benchmark.measure { iterations.times { yield } }.real / iterations
    best = seconds if seconds < best
  end
  puts "#{label.ljust(30)} #{(best * 1_000_000).round(1).to_s.rjust(9)} us"
end

keypair = Age.keygen
small = Random::Secure.random_bytes(1024)
large = Random::Secure.random_bytes(1024 * 1024)
sealed_small = Age.encrypt(small, keypair.public_key)
sealed_large = Age.encrypt(large, keypair.public_key)
key32 = Random::Secure.random_bytes(32)
nonce12 = Bytes.new(12)

puts "age-crystal (release build)"
measure("X25519 scalarmult", 100) { Age::X25519.public_from_private(key32) }
measure("keygen", 20) { Age.keygen }
measure("encrypt 1 KiB", 20) { Age.encrypt(small, keypair.public_key) }
measure("decrypt 1 KiB", 20) { Age.decrypt(sealed_small, keypair) }
measure("encrypt 1 MiB", 5) { Age.encrypt(large, keypair.public_key) }
measure("decrypt 1 MiB", 5) { Age.decrypt(sealed_large, keypair) }
measure("ChaCha20-Poly1305 1 MiB", 5) { Age::ChaCha20Poly1305.encrypt(key32, nonce12, large) }
measure("SHA-256 1 MiB", 5) { Age::SHA256.digest(large) }
measure("HMAC-SHA-256 1 MiB", 5) { Age::HMAC.digest(key32, large) }
