# Differential fuzzer: this shard against the Go `age` CLI.
#
#   crystal build --release -o /tmp/age-diff spec/support/differential/age_diff.cr
#   /tmp/age-diff                               # 2,000 files, random seed
#   /tmp/age-diff --count 20000 --seed 42
#   /tmp/age-diff --replay FILE.age FILE.key    # rerun one saved file
#   /tmp/age-diff --broken                      # must FAIL (self-test)
#
# Each file is decrypted by both implementations with the same identity. They
# have to agree on whether it is acceptable and on the plaintext, and when both
# refuse it this shard must not have released plaintext that Go withheld. An
# exception other than Age::Error is a failure too.
#
# Random corruption alone tests little, because the header MAC catches nearly
# all of it. So the corpus builder keeps the file key: a header edit gets a
# fresh valid MAC, and a payload edit is made of properly sealed chunks. Both
# parsers then have to judge the edit itself.
#
# The seed fixes which edits are made. Keys, nonces and ephemeral shares are
# random on every run, so a disagreement is saved whole (.age, .key and .txt) and
# the saved files, not the seed, are what reproduce it.
#
# Not a spec: plain `crystal spec` never runs it. It needs `age` and
# `ssh-keygen` on PATH. Not covered: passphrase files (the CLI wants a
# terminal), plugins, and the tagged types (the CLI cannot read this shard's
# identities for them).
#
# Exit status: 0 no disagreement, 1 disagreement, 2 the tool could not run.

require "file_utils"
require "option_parser"
require "../../../src/age-crystal"

module AgeDiff
  CHUNK    = Age::Stream::CHUNK_SIZE
  B64      = Age::Base64Codec::ALPHABET
  BEGIN_LN = "-----BEGIN AGE ENCRYPTED FILE-----"
  END_LN   = "-----END AGE ENCRYPTED FILE-----"

  # The tool itself cannot continue, as opposed to a disagreement.
  class ToolError < Exception
  end

  # One identity in both forms: a file for the CLI and an object for the shard.
  record Key, name : String, path : String, public_key : String,
    recipient : Age::Recipient, identity : Age::Identity

  # *plaintext* is set when both sides must accept and return exactly that.
  record Sample, kind : String, note : String, data : Bytes, key : Key, plaintext : Bytes? = nil

  record Outcome, accepted : Bool, output : Bytes, message : String, crashed : Bool = false

  # Keys for every type that both sides can decrypt.
  module Keys
    def self.generate(dir : String) : Array(Key)
      classic = Age.keygen
      pq = Age.keygen_pq
      [
        Key.new("x25519", identity_file(dir, "x25519", classic), classic.public_key.value,
          Age::X25519Recipient.new(classic.public_key), Age::X25519Identity.new(classic)),
        Key.new("mlkem768x25519", identity_file(dir, "mlkem768x25519", pq), pq.public_key.value,
          Age::MLKEM768X25519Recipient.new(pq.public_key), pq.identity),
        ssh(dir, "ssh-ed25519", ["-t", "ed25519"]),
        ssh(dir, "ssh-rsa", ["-t", "rsa", "-b", "2048"]),
      ]
    end

    private def self.identity_file(dir : String, name : String, pair : Age::Keypair) : String
      path = File.join(dir, "#{name}.key")
      File.write(path, "#{pair.secret_key.value}\n", perm: 0o600)
      path
    end

    private def self.ssh(dir : String, name : String, type : Array(String)) : Key
      path = File.join(dir, "#{name}.key")
      status = Process.run("ssh-keygen", ["-q", "-N", "", "-C", "", "-f", path] + type)
      raise ToolError.new("ssh-keygen failed for #{name}") unless status.success?
      public_key = File.read("#{path}.pub").strip
      Key.new(name, path, public_key, Age::SSH::Recipient.new(public_key), Age::SSH::Identity.new(File.read(path)))
    end
  end

  # Header lines without the footer, plus the edits applied to them before the
  # MAC is computed.
  class HeaderEditor
    getter notes = [] of String

    VERSIONS = ["age-encryption.org/v2", "age-encryption.org/v1 ", " age-encryption.org/v1",
                "age-encryption.org/v1\r", "age-encryption.org/v01", "Age-encryption.org/v1", ""]
    JUNK = ["\0", "\t", "\r", " ", "\u007f", "\u0080", "\xFF", "=", "-", "_", "+", "\u00e9"]

    def initialize(@rng : Random, @lines : Array(String))
    end

    def edit : Array(String)
      (1 + @rng.rand(2)).times { edit_once }
      @lines
    end

    private def edit_once : Nil
      case @rng.rand(4)
      when 0 then edit_stanzas
      when 1 then edit_structure
      else        edit_line
      end
    end

    private def edit_line : Nil
      index = @rng.rand(@lines.size)
      line = @lines[index]
      kind = @rng.rand(7)
      @lines[index] = case kind
                      when 0 then line + JUNK.sample(@rng)
                      when 1 then JUNK.sample(@rng) + line
                      when 2 then line.sub(" ", "  ")
                      when 3 then line.empty? ? "A" : line.byte_slice(0, line.bytesize - 1)
                      when 4 then replace_byte(line, line.bytesize - 1, B64[@rng.rand(64)].to_s)
                      when 5 then replace_byte(line, @rng.rand(line.bytesize + 1), JUNK.sample(@rng))
                      else        replace_byte(line, @rng.rand(line.bytesize + 1), B64[@rng.rand(64)].to_s)
                      end
      @notes << "line #{index} edit #{kind}"
    end

    private def replace_byte(line : String, at : Int32, text : String) : String
      return line + text if at < 0 || at >= line.bytesize
      line.byte_slice(0, at) + text + line.byte_slice(at + 1)
    end

    private def edit_structure : Nil
      index = @rng.rand(@lines.size)
      kind = @rng.rand(6)
      case kind
      when 0 then @lines.insert(index, "")
      when 1 then @lines.delete_at(index)
      when 2 then @lines.insert(index, @lines[index])
      when 3 then @lines.swap(index, @rng.rand(@lines.size))
      when 4 then split_line(index)
      else        @lines[0] = VERSIONS.sample(@rng)
      end
      @notes << "structure #{index} edit #{kind}"
    end

    private def split_line(index : Int32) : Nil
      line = @lines[index]
      at = @rng.rand(line.bytesize + 1)
      @lines[index] = line.byte_slice(0, at)
      @lines.insert(index + 1, line.byte_slice(at))
    end

    # Whole extra stanzas, most of them valid: an unknown type must be skipped.
    # The rare cases sit on both sides of the stanza and argument caps.
    private def edit_stanzas : Nil
      at = stanza_starts.sample(@rng)
      kind = @rng.rand(12)
      added = case kind
              when 0 then Array.new(1022 + @rng.rand(3)) { ["-> grease", ""] }.flatten
              when 1 then ["-> grease" + " a" * (126 + @rng.rand(4)), ""]
              when 2 then own_stanza
              when 3 then ["-> #{%w[X25519 scrypt ssh-rsa ssh-ed25519 mlkem768x25519].sample(@rng)}", ""]
              else        grease
              end
      @lines[at, 0] = added
      @notes << "stanza at #{at} kind #{kind}"
    end

    private def grease : Array(String)
      body = Age::Format.b64_encode(@rng.random_bytes([0, 1, 32, 47, 48, 49, 96, 100].sample(@rng)))
      lines = ["-> #{(1 + @rng.rand(4)).times.map { @rng.hex(1 + @rng.rand(20)) }.join(' ')}"]
      while body.bytesize >= 64
        lines << body.byte_slice(0, 64)
        body = body.byte_slice(64)
      end
      lines << body
    end

    # A copy of the first stanza, which the identity can open.
    private def own_stanza : Array(String)
      starts = stanza_starts
      return grease if starts.size < 2
      @lines[starts[0]...starts[1]]
    end

    # Where a stanza can be inserted: before each "->" line, and at the end.
    private def stanza_starts : Array(Int32)
      starts = (0...@lines.size).select { |index| @lines[index].starts_with?("-> ") }
      starts << @lines.size
    end
  end

  # Builds the corpus. Every kind of file is a method returning a Sample.
  class Corpus
    KINDS = %w[valid go-encrypted header footer payload armor bytes]

    def initialize(@keys : Array(Key), @seed : UInt64, @dir : String, @age : String)
    end

    def sample(index : Int32) : Sample
      # Seeded per file, so the edits do not depend on worker scheduling.
      rng = Random.new(@seed &+ index.to_u64 &* 0x9e3779b97f4a7c15_u64)
      key = @keys.sample(rng)
      case KINDS[index % KINDS.size]
      when "valid"        then valid(rng, key)
      when "go-encrypted" then go_encrypted(rng, key, index)
      when "header"       then header(rng, key)
      when "footer"       then footer(rng, key)
      when "payload"      then payload(rng, key)
      when "armor"        then armor(rng, key)
      else                     bytes(rng, key)
      end
    end

    private def valid(rng, key) : Sample
      plaintext = plaintext(rng)
      # A post-quantum recipient cannot share a header with a classical one.
      others = key.recipient.postquantum? ? [] of Key : @keys.reject(&.recipient.postquantum?)
      recipients = ([key] + others.sample(rng.rand(others.size + 1), rng)).shuffle(rng).map(&.recipient)
      armored = rng.rand(2) == 0
      data = Age.encrypt(plaintext, recipients, armor: armored)
      Sample.new("valid", "#{plaintext.size} bytes, #{recipients.size} recipients, armor #{armored}", data, key, plaintext)
    end

    private def go_encrypted(rng, key, index) : Sample
      plaintext = plaintext(rng)
      path = File.join(@dir, "plain-#{index}")
      File.write(path, plaintext)
      args = ["-r", key.public_key]
      args << "-a" if rng.rand(2) == 0
      output = IO::Memory.new
      error = IO::Memory.new
      status = Process.run(@age, args + [path], output: output, error: error)
      raise ToolError.new("age could not encrypt: #{error}") unless status.success?
      Sample.new("go-encrypted", "#{plaintext.size} bytes, #{args.size == 3 ? "armored" : "binary"}", output.to_slice, key, plaintext)
    ensure
      File.delete?(path) if path
    end

    private def header(rng, key) : Sample
      file_key = rng.random_bytes(16)
      editor = HeaderEditor.new(rng, header_lines(key, file_key))
      text = editor.edit.join('\n') + "\n---"
      data = join("#{text} #{mac(file_key, text)}\n".to_slice, Age::Stream.encrypt(file_key, "header case".to_slice))
      Sample.new("header", editor.notes.join(", "), data, key)
    end

    # Edits to the MAC line, which the MAC itself does not cover.
    private def footer(rng, key) : Sample
      file_key = rng.random_bytes(16)
      text = header_lines(key, file_key).join('\n') + "\n---"
      good = mac(file_key, text)
      last = B64[rng.rand(64)]
      footers = ["  #{good}\n", " #{good} \n", " #{good}=\n", " #{good}\r\n", " #{good}", " #{good} x\n", "\n", " \n",
                 "#{good}\n", "- #{good}\n", "\t#{good}\n", " #{good[0..-2]}#{last}\n", " #{good[0..-2]}\n", " #{good}A\n",
                 " #{good}\n\n", " #{good}\n"]
      choice = rng.rand(footers.size)
      data = join((text + footers[choice]).to_slice, Age::Stream.encrypt(file_key, "footer case".to_slice))
      Sample.new("footer", "variant #{choice}", data, key)
    end

    # Correctly sealed chunks in a wrong arrangement, sizes, counter or flag.
    private def payload(rng, key) : Sample
      file_key = rng.random_bytes(16)
      nonce = rng.random_bytes(16)
      stream_key = Age::HKDF.sha256(file_key, nonce, "payload".to_slice, 32)
      count = 1 + rng.rand(3)
      last_size = [0, 1, 100, CHUNK - 1, CHUNK].sample(rng)
      chunks = Array.new(count) do |index|
        last = index == count - 1
        seal(stream_key, rng.random_bytes(last ? last_size : CHUNK), index, last)
      end
      kind = rng.rand(11)
      edit_chunks(rng, kind, chunks, stream_key, last_size)
      if kind == 9 # a payload that ends inside its nonce
        nonce = nonce[0, rng.rand(16)]
        chunks.clear
      end
      data = join(Age::Format.write_header(key.recipient.wrap_all(file_key), file_key).to_slice, nonce, join(chunks))
      Sample.new("payload", "#{count} chunks, last #{last_size}, edit #{kind}", data, key)
    end

    private def edit_chunks(rng, kind, chunks, stream_key, last_size) : Nil
      count = chunks.size
      case kind
      when 0 then chunks.pop
      when 1 then chunks << chunks.last
      when 2 then chunks.swap(0, count - 1)
      when 3 then chunks << rng.random_bytes(1 + rng.rand(40))
      when 4 then chunks[-1] = seal(stream_key, rng.random_bytes(last_size), count - 1, false)
      when 5 then chunks[-1] = seal(stream_key, rng.random_bytes(last_size), count, true)
      when 6 then chunks[0] = seal(stream_key, rng.random_bytes([0, 1, CHUNK - 1, CHUNK].sample(rng)), 0, rng.rand(2) == 0)
      when 7 then chunks << seal(stream_key, Bytes.empty, count, true)
      when 8 then chunks[-1] = chunks[-1][0, rng.rand(chunks[-1].size)]
      end
    end

    private def armor(rng, key) : Sample
      sealed = Age.encrypt(rng.random_bytes([0, 1, 30, 47, 48, 49, 200].sample(rng)), key.recipient, armor: true)
      lines = String.new(sealed).lines
      kind = rng.rand(14)
      text = kind < 8 ? edit_armor_lines(rng, kind, lines) : wrap_armor(rng, kind, lines.join('\n') + "\n")
      Sample.new("armor", "edit #{kind}", text.to_slice, key)
    end

    private def edit_armor_lines(rng, kind, lines) : String
      at = rng.rand(lines.size)
      case kind
      when 0 then lines[at] += ["\r", " ", "\t", "=", "\r\r", "A", "\0"].sample(rng)
      when 1 then lines.insert(at, ["", " ", "AAAA", BEGIN_LN, END_LN].sample(rng))
      when 2 then lines.delete_at(at)
      when 3 then lines[at] = lines[at].downcase
      when 4 then lines[at] = lines[at].sub(/[A-Za-z]/, ["-", "_", " ", "=", "\r"].sample(rng))
      when 5 then lines[-2] = lines[-2].rstrip('=')
      when 6 then lines[-2] = lines[-2].sub(/.(=*)$/) { |tail| B64[rng.rand(64)] + tail.lchop }
      else
        body = lines[1...-1].join
        width = [48, 60, 63, 65, 68, 128].sample(rng)
        lines = [lines[0]] + body.scan(/.{1,#{width}}/).map(&.[0]) + [lines[-1]]
      end
      lines.join('\n') + "\n"
    end

    private def wrap_armor(rng, kind, text) : String
      space = [" ", "\n", "\t", "\r\n", "\v", "\f", "\u0085", "\u00a0", "\u2003", "\u3000",
               "\u2028\n", "\u00a0\n", "\u200b", "\xC2", "\xE2\x80"].sample(rng)
      # Around the 1024-byte whitespace cap, and anywhere inside it.
      count = rng.rand(2) == 0 ? rng.rand(200) : [511, 512, 1022, 1023, 1024, 1025, 2000].sample(rng)
      case kind
      when  8 then space * count + text
      when  9 then text + space * count
      when 10 then text.gsub("\n", "\r\n")
      when 11 then text.rstrip
      when 12 then text + text
      else         ["x", "\u{feff}", "hello\n"].sample(rng) + text
      end
    end

    # Blind edits anywhere in a small binary file.
    private def bytes(rng, key) : Sample
      data = Age.encrypt(rng.random_bytes(rng.rand(60)), key.recipient)
      at = rng.rand(data.size)
      kind = rng.rand(5)
      edited = case kind
               when 0 then data[0, at]
               when 1 then join(data[0, at], rng.random_bytes(1 + rng.rand(4)), data[at..])
               when 2 then join(data[0, at], data[Math.min(data.size, at + 1 + rng.rand(4))..])
               when 3 then join(data, rng.random_bytes(1 + rng.rand(20)))
               else
                 data[at] ^= (1 << rng.rand(8)).to_u8
                 data
               end
      Sample.new("bytes", "edit #{kind} at #{at}", edited, key)
    end

    private def plaintext(rng) : Bytes
      sizes = [0, 1, 15, 16, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 1]
      rng.random_bytes(rng.rand(3) == 0 ? rng.rand(3 * CHUNK) : sizes.sample(rng))
    end

    private def header_lines(key : Key, file_key : Bytes) : Array(String)
      Age::Format.write_header(key.recipient.wrap_all(file_key), file_key).lines[0..-2]
    end

    private def mac(file_key : Bytes, text : String) : String
      mac_key = Age::HKDF.sha256(file_key, Bytes.empty, "header".to_slice, 32)
      Age::Format.b64_encode(Age::HMAC.digest(mac_key, text.to_slice))
    end

    private def seal(stream_key : Bytes, plain : Bytes, counter : Int32, last : Bool) : Bytes
      nonce = Bytes.new(12)
      IO::ByteFormat::BigEndian.encode(counter, nonce[7, 4])
      nonce[11] = last ? 1_u8 : 0_u8
      Age::ChaCha20Poly1305.encrypt(stream_key, nonce, plain)
    end

    private def join(*parts : Bytes) : Bytes
      join(parts.to_a)
    end

    private def join(parts : Array(Bytes)) : Bytes
      io = IO::Memory.new
      parts.each { |part| io.write(part) }
      io.to_slice
    end
  end

  # Runs both implementations over the corpus and records what they disagree on.
  class Runner
    getter failures = 0

    def initialize(@age : String, @dir : String, @repro_dir : String, @keep : Int32, @broken : Bool)
      @counts = Hash(String, Array(Int32)).new { |hash, kind| hash[kind] = [0, 0, 0] }
      @tool_error = nil.as(Exception?)
    end

    def run(corpus : Corpus, count : Int32, jobs : Int32) : Nil
      queue = Channel(Int32).new
      done = Channel(Nil).new
      jobs.times do
        spawn do
          while index = queue.receive?
            attempt(corpus, index)
          end
          done.send(nil)
        end
      end
      count.times do |index|
        break if @tool_error
        queue.send(index)
      end
      queue.close
      jobs.times { done.receive }
      @tool_error.try { |error| raise error }
    end

    # A worker must not die: the queue would never drain.
    private def attempt(corpus : Corpus, index : Int32) : Nil
      check(corpus.sample(index), index.to_s) unless @tool_error
    rescue error
      @tool_error ||= error
    end

    def check(sample : Sample, label : String) : Nil
      ours = decrypt_here(sample)
      theirs = decrypt_with_go(sample, label)
      count = @counts[sample.kind]
      count[theirs.accepted ? 0 : 1] += 1
      count[2] += 1 if ours.output.size < theirs.output.size
      return unless problem = disagreement(sample, ours, theirs)
      @failures += 1
      report(sample, label, problem, ours, theirs)
    end

    def summary : String
      String.build do |io|
        io << "kind            accepted  refused  released less than Go\n"
        @counts.to_a.sort_by!(&.first).each do |kind, count|
          io << kind.ljust(16) << count[0].to_s.rjust(8) << count[1].to_s.rjust(9) << count[2].to_s.rjust(9) << '\n'
        end
      end
    end

    private def decrypt_here(sample : Sample) : Outcome
      output = IO::Memory.new
      begin
        Age.decrypt(IO::Memory.new(sample.data), output, sample.key.identity)
        Outcome.new(true, output.to_slice, "accepted")
      rescue error : Age::Error
        # The self-test plays a library that ignores its own errors.
        Outcome.new(@broken, output.to_slice, error.message || "Age::Error")
      rescue error
        Outcome.new(false, output.to_slice, "#{error.class}: #{error.message}", crashed: true)
      end
    end

    private def decrypt_with_go(sample : Sample, label : String) : Outcome
      path = File.join(@dir, "case-#{label}.age")
      File.write(path, sample.data)
      output = IO::Memory.new
      error = IO::Memory.new
      status = Process.run(@age, ["-d", "-i", sample.key.path, path], output: output, error: error)
      unless status.normal_exit? && status.exit_code.in?(0, 1)
        raise ToolError.new("age stopped unexpectedly on #{sample.kind} (#{sample.note}): #{error}")
      end
      Outcome.new(status.success?, output.to_slice, status.success? ? "accepted" : go_message(error.to_s))
    ensure
      File.delete?(path) if path
    end

    # The CLI can print warnings and hints around the error itself.
    private def go_message(text : String) : String
      lines = text.lines
      lines.find(&.starts_with?("age: error:")) || lines.first? || "no message"
    end

    private def disagreement(sample : Sample, ours : Outcome, theirs : Outcome) : String?
      return "the shard raised something other than Age::Error" if ours.crashed
      return "the shard accepts what Go refuses" if ours.accepted && !theirs.accepted
      return "the shard refuses what Go accepts" if theirs.accepted && !ours.accepted
      if expected = sample.plaintext
        return "a valid file was refused by both" unless ours.accepted
        return "the plaintext is not what was encrypted" unless ours.output == expected
      end
      return "the plaintexts differ" if ours.accepted && ours.output != theirs.output
      "the shard released plaintext Go did not" unless released_prefix?(ours.output, theirs.output)
    end

    # Releasing fewer authenticated chunks before failing is safe. Releasing
    # more, or different bytes, is not.
    private def released_prefix?(ours : Bytes, theirs : Bytes) : Bool
      ours.size <= theirs.size && ours == theirs[0, ours.size]
    end

    private def report(sample, label, problem, ours, theirs) : Nil
      base = File.join(@repro_dir, "age-diff-#{label}")
      text = <<-TEXT
        #{problem}
          file:  #{sample.kind}, #{sample.note}, key #{sample.key.name}
          shard: #{ours.message.inspect} (#{ours.output.size} bytes out)
          go:    #{theirs.message.inspect} (#{theirs.output.size} bytes out)
        TEXT
      # Printing and saving everything a systematic difference produces would
      # bury the first few, which are the ones that get read.
      return if @failures > @keep
      Dir.mkdir_p(@repro_dir)
      File.write("#{base}.age", sample.data)
      File.copy(sample.key.path, "#{base}.key") unless sample.kind == "replay"
      File.write("#{base}.txt", text + "\n")
      puts text, "  saved: #{base}.age, .key, .txt"
    end
  end

  # Loads one saved identity file, whichever type it holds.
  def self.load_key(path : String) : Key
    text = File.read(path)
    if text.includes?("OPENSSH PRIVATE KEY")
      # Only the identity matters here, so any recipient fills the other field.
      return Key.new("ssh", path, "", Age::X25519Recipient.new(Age.keygen.public_key), Age::SSH::Identity.new(text))
    end
    secret = text.lines.find(&.starts_with?("AGE-SECRET-KEY-")) || raise ToolError.new("no identity in #{path}")
    pair = Age.keypair_from_secret(secret.strip)
    identity = pair.secret_key.post_quantum? ? pair.identity : Age::X25519Identity.new(pair)
    Key.new("age", path, "", Age::X25519Recipient.new(Age.keygen.public_key), identity)
  end

  def self.main(args : Array(String)) : Int32
    count = 2000
    seed = Random::Secure.rand(UInt64)
    jobs = 4
    repro_dir = File.join(Dir.tempdir, "age-diff-repro")
    keep = 20
    broken = replay = false
    OptionParser.parse(args) do |parser|
      parser.banner = "Usage: age-diff [options] | age-diff --replay FILE.age FILE.key"
      parser.on("--count N", "files to generate (default 2000)") { |value| count = value.to_i }
      parser.on("--seed N", "seed for the choice of edits") { |value| seed = value.to_u64 }
      parser.on("--jobs N", "age processes at a time (default 4)") { |value| jobs = value.to_i }
      parser.on("--out DIR", "where disagreements are saved") { |value| repro_dir = value }
      parser.on("--keep N", "how many disagreements to print and save (default 20)") { |value| keep = value.to_i }
      parser.on("--replay", "check one saved file") { replay = true }
      parser.on("--broken", "self-test: ignore the shard's errors, must exit 1") { broken = true }
      parser.on("-h", "--help", "show this help") { puts parser; exit 0 }
    end
    raise ToolError.new("--count and --jobs must be positive") unless count > 0 && jobs > 0
    age = Process.find_executable("age") || raise ToolError.new("age is not on PATH")
    Process.find_executable("ssh-keygen") || raise ToolError.new("ssh-keygen is not on PATH")

    dir = File.tempname("age-diff")
    Dir.mkdir(dir, 0o700)
    begin
      runner = Runner.new(age, dir, repro_dir, keep, broken)
      if replay
        raise ToolError.new("--replay needs FILE.age and FILE.key") unless args.size == 2
        data = File.read(args[0]).to_slice
        runner.check(Sample.new("replay", args[0], data, load_key(args[1])), "replay")
      else
        puts "age #{`#{Process.quote(age)} --version`.strip}, #{count} files, --seed #{seed}"
        runner.run(Corpus.new(Keys.generate(dir), seed, dir, age), count, jobs)
      end
      puts runner.summary, "#{runner.failures} disagreements"
      runner.failures == 0 ? 0 : 1
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end

begin
  exit AgeDiff.main(ARGV)
rescue error : AgeDiff::ToolError | OptionParser::Exception | ArgumentError
  STDERR.puts "age-diff: #{error.message}"
  exit 2
end
