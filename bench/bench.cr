require "benchmark"
require "../src/age-crystal"

# Latency and throughput figures for the hot paths. Build with --release: the
# debug build is dominated by Crystal's overflow and bounds checks.
#
#   crystal build --release -o /tmp/age-bench bench/bench.cr && /tmp/age-bench
#
# Latency is the best of three runs, per operation. Throughput is the payload
# size over that latency, so it reports the same measurement in MiB/s. Nothing
# here asserts a threshold: numbers move with the machine, so this stays a
# manual tool.

private def measure(label : String, iterations : Int32, &) : Float64
  yield
  best = Float64::MAX
  3.times do
    seconds = Benchmark.measure { iterations.times { yield } }.real / iterations
    best = seconds if seconds < best
  end
  puts "#{label.ljust(30)} #{(best * 1_000_000).round(1).to_s.rjust(9)} us"
  best
end

private def report_throughput(label : String, mib : Float64, seconds : Float64) : Nil
  puts "#{label.ljust(30)} #{(mib / seconds).round(1).to_s.rjust(9)} MiB/s"
end

keypair = Age.keygen
key32 = Random::Secure.random_bytes(32)
nonce12 = Bytes.new(12)
large = Random::Secure.random_bytes(1024 * 1024)

# Spans the chunk boundary: empty still seals one chunk, 64 KiB is exactly one.
payloads = {
  "0 B"    => Bytes.empty,
  "16 B"   => Random::Secure.random_bytes(16),
  "1 KiB"  => Random::Secure.random_bytes(1024),
  "64 KiB" => Random::Secure.random_bytes(64 * 1024),
  "1 MiB"  => large,
}

puts "age-crystal (release build)"
puts
puts "latency"
timings = {} of String => Float64

measure("X25519 scalarmult", 100) { Age::X25519.public_from_private(key32) }
measure("keygen", 20) { Age.keygen }

payloads.each do |name, data|
  sealed = Age.encrypt(data, keypair.public_key)
  iterations = data.size > 64 * 1024 ? 5 : 20
  timings["encrypt #{name}"] = measure("encrypt #{name}", iterations) { Age.encrypt(data, keypair.public_key) }
  timings["decrypt #{name}"] = measure("decrypt #{name}", iterations) { Age.decrypt(sealed, keypair) }
end

timings["ChaCha20-Poly1305"] = measure("ChaCha20-Poly1305 1 MiB", 5) { Age::ChaCha20Poly1305.encrypt(key32, nonce12, large) }
timings["SHA-256"] = measure("SHA-256 1 MiB", 5) { Age::SHA256.digest(large) }
timings["HMAC-SHA-256"] = measure("HMAC-SHA-256 1 MiB", 5) { Age::HMAC.digest(key32, large) }

puts
puts "throughput (1 MiB)"
report_throughput("encrypt", 1.0, timings["encrypt 1 MiB"])
report_throughput("decrypt", 1.0, timings["decrypt 1 MiB"])
report_throughput("ChaCha20-Poly1305", 1.0, timings["ChaCha20-Poly1305"])
report_throughput("SHA-256", 1.0, timings["SHA-256"])
report_throughput("HMAC-SHA-256", 1.0, timings["HMAC-SHA-256"])
