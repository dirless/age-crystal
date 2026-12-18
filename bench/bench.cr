require "benchmark"
require "../src/age-crystal"

# Latency and throughput figures for the hot paths. Build with --release: the
# debug build is dominated by Crystal's overflow and bounds checks.
#
#   crystal build --release -o /tmp/age-bench bench/bench.cr && /tmp/age-bench
#
# Latency is the best of three runs, per operation. Throughput is the payload
# size over that latency, so it reports the same measurement in MiB/s.
#
# Thresholds are opt in, because absolute numbers move with the machine and a
# budget that is safe on a shared CI runner fails on a busy one. Set
# AGE_BENCH_MAX_US to a semicolon separated list of "label=microseconds" pairs
# to turn this into a regression gate; any overrun exits non-zero. Use it on a
# stable runner, for example:
#
#   AGE_BENCH_MAX_US="X25519 scalarmult=80;encrypt 1 MiB=4000;SHA-256 1 MiB=2000" \
#     /tmp/age-bench
#
# The armored rows are separate labels ("encrypt 1 MiB armored" and
# "decrypt 1 MiB armored") because the binary rows cannot see a regression in
# the base64 wrapping.

# Every measurement, in microseconds, keyed by the printed label, so the
# optional budget check at the end can look them up.
module BenchBudgets
  TIMINGS = {} of String => Float64
end

private def measure(label : String, iterations : Int32, &) : Float64
  yield
  best = Float64::MAX
  3.times do
    seconds = Benchmark.measure { iterations.times { yield } }.real / iterations
    best = seconds if seconds < best
  end
  BenchBudgets::TIMINGS[label] = best * 1_000_000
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

# The armored paths are where the base64 wrapping happens, so they get their own
# rows: the binary measurements above cannot see a regression in them.
armored_large = Age.encrypt(large, keypair.public_key, armor: true)
timings["encrypt 1 MiB armored"] = measure("encrypt 1 MiB armored", 5) { Age.encrypt(large, keypair.public_key, armor: true) }
timings["decrypt 1 MiB armored"] = measure("decrypt 1 MiB armored", 5) { Age.decrypt(armored_large, keypair) }

xwing_seed = Random::Secure.random_bytes(32)
xwing_key = Age::HPKE::XWingSuite::PrivateKey.new(xwing_seed)
_xwing_secret, xwing_enc = Age::HPKE::XWingSuite.encap(xwing_key.public_key)
timings["X-Wing decap (seed)"] = measure("X-Wing decap (seed)", 5) { Age::HPKE::XWingSuite.decap(xwing_enc, xwing_seed) }
timings["X-Wing decap (PrivateKey)"] = measure("X-Wing decap (PrivateKey)", 5) { Age::HPKE::XWingSuite.decap(xwing_enc, xwing_key) }

pq_keypair = Age.keygen_pq
pq_sealed = Age.encrypt("small", pq_keypair.public_key)
timings["decrypt PQ (Keypair reused)"] = measure("decrypt PQ (Keypair reused)", 20) { Age.decrypt(pq_sealed, pq_keypair) }
timings["decrypt PQ (SecretKey rebuilt)"] = measure("decrypt PQ (SecretKey rebuilt)", 20) { Age.decrypt(pq_sealed, pq_keypair.secret_key) }

timings["ChaCha20-Poly1305"] = measure("ChaCha20-Poly1305 1 MiB", 5) { Age::ChaCha20Poly1305.encrypt(key32, nonce12, large) }
timings["SHA-256"] = measure("SHA-256 1 MiB", 5) { Age::SHA256.digest(large) }
timings["HMAC-SHA-256"] = measure("HMAC-SHA-256 1 MiB", 5) { Age::HMAC.digest(key32, large) }

puts
puts "throughput (1 MiB)"
report_throughput("encrypt", 1.0, timings["encrypt 1 MiB"])
report_throughput("decrypt", 1.0, timings["decrypt 1 MiB"])
report_throughput("encrypt armored", 1.0, timings["encrypt 1 MiB armored"])
report_throughput("decrypt armored", 1.0, timings["decrypt 1 MiB armored"])
report_throughput("ChaCha20-Poly1305", 1.0, timings["ChaCha20-Poly1305"])
report_throughput("SHA-256", 1.0, timings["SHA-256"])
report_throughput("HMAC-SHA-256", 1.0, timings["HMAC-SHA-256"])

# The optional gate: no budgets set means the run stays a report.
budgets = ENV["AGE_BENCH_MAX_US"]?
if budgets
  puts
  puts "budgets (AGE_BENCH_MAX_US)"
  exceeded = [] of String
  budgets.split(';').each do |entry|
    next if entry.empty?

    parts = entry.split('=', 2)
    unless parts.size == 2
      abort "AGE_BENCH_MAX_US: expected label=microseconds, got #{entry.inspect}"
    end

    label = parts[0]
    budget = parts[1].to_f?
    # NaN parses as a number and both comparisons against it are false, so a
    # non-finite or negative budget would print OVER and still exit 0.
    unless budget && budget.finite? && budget >= 0
      abort "AGE_BENCH_MAX_US: #{parts[1].inspect} is not a finite, non-negative number of microseconds in #{entry.inspect}"
    end

    measured = BenchBudgets::TIMINGS[label]?
    unless measured
      abort "AGE_BENCH_MAX_US: no measurement labelled #{label.inspect}"
    end

    verdict = measured <= budget ? "ok" : "OVER"
    puts "#{label.ljust(30)} #{measured.round(1).to_s.rjust(9)} us <= #{budget.round(1)} us  #{verdict}"
    exceeded << label if measured > budget
  end

  abort "bench budget exceeded: #{exceeded.join(", ")}" unless exceeded.empty?
end
