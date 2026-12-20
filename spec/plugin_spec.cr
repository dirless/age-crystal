require "./support/minitest_helper"
require "../src/age/plugin"
require "file_utils"

# The test vectors below are the exact bytes Go's `format.Stanza.Marshal`
# produces, which is what the plugin protocol uses for every message. They are
# written out literally instead of computed, so the encoder cannot agree with a
# wrong expectation in a round trip.
#
# No real age plugin binary (age-plugin-yubikey, age-plugin-tpm, ...) is
# available here, so the end-to-end cases below drive a `sh` stub that speaks
# the protocol with bytes built by this shard's own encoder. The framing itself
# was verified separately against the real Go client: a plugin server written
# with `Age::Plugin::Reader`/`Framing` satisfied `age` v1.2.1 for both
# `age -e -r age1...` and `age -d -i AGE-PLUGIN-...`, which exercises Go's
# Stanza.Marshal and StanzaReader against this module in both directions.
# The independent fixture under spec/support/age_plugin_fixture.sh replies with
# literal wire bytes instead, so the client is also driven by bytes its own
# encoder did not produce.
private FIXTURE_DONE          = "-> done\n\n"
private FIXTURE_ADD_RECIPIENT = "-> add-recipient age1plugin1xyz\n\n"
private FIXTURE_FILE_KEY      = "-> wrap-file-key\nAAECAwQFBgcICQoLDA0ODw\n"
private FIXTURE_BODY_48       = "-> x\n#{"A" * 64}\n\n"
private FIXTURE_BODY_49       = "-> x\n#{"A" * 64}\nAA\n"

private FILE_KEY = Bytes.new(Age::FILE_KEY_SIZE, &.to_u8)

private SH             = Process.find_executable("sh")
private PLUGIN_FIXTURE = File.join(__DIR__, "support", "age_plugin_fixture.sh")

# Writes a stub plugin into `dir`. The script emits `reply` on stdout, closes
# stdout so a truncated reply reaches the client as EOF rather than hanging,
# then reads its stdin to EOF into a capture file, then exits with `exit_code`.
# That ordering matters: the plugin must consume everything the client writes
# (the `ok` acknowledgements) without waiting for EOF before replying, or the
# two processes would deadlock.
private def write_stub(
  dir : String,
  name : String,
  reply : Bytes,
  exit_code : Int32 = 0,
  stderr_text : String = "",
  stderr_first : String = "",
) : {String, String}
  reply_path = File.join(dir, "#{name}.reply")
  capture_path = File.join(dir, "#{name}.capture")
  script_path = File.join(dir, name)
  File.write(reply_path, reply)
  File.write(script_path, <<-SH)
    #!/bin/sh
    : > '#{capture_path}'
    #{stderr_first}
    cat '#{reply_path}'
    exec 1>&-
    cat > '#{capture_path}'
    echo '#{stderr_text}' >&2
    exit #{exit_code}
    SH
  File.chmod(script_path, 0o755)
  {script_path, capture_path}
end

# True when `text` is free of C0 (bar newline and tab), DEL and C1 controls.
private def clean?(text : String) : Bool
  text.each_char.none? { |c| (c.ord < 0x20 && c != '\n' && c != '\t') || c.ord.in?(0x7f..0x9f) }
end

# Hands out at most `@step` bytes per read, so a line has to survive being
# buffered in pieces.
private class TrickleMessageIO < IO
  def initialize(@data : Bytes, @step : Int32)
    @pos = 0
  end

  def read(slice : Bytes) : Int32
    return 0 if @pos >= @data.size

    count = Math.min(Math.min(@step, slice.size), @data.size - @pos)
    @data[@pos, count].copy_to(slice)
    @pos += count
    count
  end

  def write(slice : Bytes) : NoReturn
    raise IO::Error.new "read only"
  end
end

private def reply(*messages : Age::Plugin::Message) : Bytes
  reply(messages.to_a)
end

private def reply(messages : Array(Age::Plugin::Message)) : Bytes
  all = messages.dup
  all << Age::Plugin::Message.new("done") unless all.last?.try(&.type) == "done"
  io = IO::Memory.new
  all.each do |message|
    Age::Plugin::Framing.write(io, message.type, message.args, message.body)
  end
  io.to_slice
end

private def stanza(type : String, args : Array(String), body : Bytes) : Age::Plugin::Message
  Age::Plugin::Message.new("recipient-stanza", ["0", type] + args, body)
end

# Runs the block in a fiber and flunks instead of hanging the suite if it does
# not finish within `seconds` (a hung fiber is abandoned, not killed).
private def within_timeout(seconds : Time::Span = 20.seconds, &block : -> T) : T forall T
  done = Channel(T | Exception).new(1)
  spawn do
    done.send(block.call)
  rescue ex
    done.send(ex)
  end
  select
  when result = done.receive
    raise result if result.is_a?(Exception)
    result.as(T)
  when timeout(seconds)
    raise "timed out after #{seconds}"
  end
end

private def with_stub_dir(& : String -> T) : T forall T
  dir = File.join(Dir.tempdir, "age-plugin-#{Random::Secure.hex(8)}")
  Dir.mkdir(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

# One message decoded from `bytes`, with errors left to escape so a negative
# case really asserts on the decoder.
private def decode_one(bytes : String) : Age::Plugin::Message
  Age::Plugin::Reader.new(IO::Memory.new(bytes)).read_message
end

describe Age::Plugin do
  describe ".framing" do
    it "encodes an empty body as a single blank line" do
      assert_equal FIXTURE_DONE, Age::Plugin::Framing.encode("done")
    end

    it "encodes a single argument" do
      assert_equal FIXTURE_ADD_RECIPIENT, Age::Plugin::Framing.encode("add-recipient", ["age1plugin1xyz"])
    end

    it "encodes a body that fits on one short line" do
      assert_equal FIXTURE_FILE_KEY, Age::Plugin::Framing.encode("wrap-file-key", body: FILE_KEY)
    end

    it "adds the mandatory blank line when the body fills a whole line" do
      assert_equal FIXTURE_BODY_48, Age::Plugin::Framing.encode("x", body: Bytes.new(48, 0_u8))
    end

    it "wraps a body that crosses a line boundary" do
      assert_equal FIXTURE_BODY_49, Age::Plugin::Framing.encode("x", body: Bytes.new(49, 0_u8))
    end

    it "rejects an empty message type" do
      assert_raises(Age::Error) { Age::Plugin::Framing.encode("") }
    end

    it "rejects a type or argument containing a space" do
      assert_raises(Age::Error) { Age::Plugin::Framing.encode("two words") }
      assert_raises(Age::Error) { Age::Plugin::Framing.encode("x", ["two words"]) }
    end

    it "rejects a non-printable argument" do
      assert_raises(Age::Error) { Age::Plugin::Framing.encode("x", ["bad\narg"]) }
    end
  end

  describe ".reader" do
    it "decodes a message with arguments and a body" do
      body = Bytes.new(32, 7_u8)
      message = decode_one(Age::Plugin::Framing.encode("recipient-stanza", ["0", "X25519", "abc"], body))
      assert_equal "recipient-stanza", message.type
      assert_equal ["0", "X25519", "abc"], message.args
      assert_equal body, message.body
    end

    it "decodes an empty body as zero bytes" do
      message = decode_one(FIXTURE_DONE)
      assert_equal "done", message.type
      assert_equal Bytes.empty, message.body
    end

    it "decodes a 48-byte body that ends with a blank line" do
      assert_equal Bytes.new(48, 0_u8), decode_one(FIXTURE_BODY_48).body
    end

    it "decodes consecutive messages without losing the buffer" do
      io = IO::Memory.new(FIXTURE_DONE + FIXTURE_ADD_RECIPIENT)
      reader = Age::Plugin::Reader.new(io)
      assert_equal "done", reader.read_message.type
      assert_equal "add-recipient", reader.read_message.type
    end

    it "rejects a line that is not a stanza" do
      assert_raises(Age::Error) { decode_one("not a stanza\n") }
    end

    it "rejects a missing type" do
      assert_raises(Age::Error) { decode_one("-> \n\n") }
    end

    it "rejects a trailing space in the header line" do
      assert_raises(Age::Error) { decode_one("-> done \n\n") }
    end

    it "rejects a truncated header line" do
      assert_raises(Age::Error) { decode_one("-> done") }
    end

    it "rejects a body that never ends with a short line" do
      assert_raises(Age::Error) { decode_one("-> x\n#{"A" * 64}") }
    end

    it "rejects a body line longer than 64 columns" do
      assert_raises(Age::Error) { decode_one("-> x\n#{"A" * 68}\n") }
    end

    it "rejects padded base64 in a body line" do
      assert_raises(Age::Error) { decode_one("-> x\nAAECAwQFBgcICQoLDA0ODw==\n") }
    end

    it "rejects non-canonical base64 trailing bits" do
      # "YR" decodes to the same byte as "YQ" but is not the canonical encoding.
      assert_raises(Age::Error) { decode_one("-> x\nYR\n") }
    end

    it "rejects a non-base64 body line" do
      assert_raises(Age::Error) { decode_one("-> x\n!!!!\n") }
    end

    it "rejects a body larger than the message cap" do
      oversized = "-> x\n#{"A" * 64}\n#{"A" * 64}\n\n"
      reader = Age::Plugin::Reader.new(IO::Memory.new(oversized), max_message: 64)
      assert_raises(Age::Error) { reader.read_message }
    end

    it "decodes a multi-line body" do
      body = Bytes.new(100, 9_u8)
      assert_equal body, decode_one(Age::Plugin::Framing.encode("x", body: body)).body
    end

    it "decodes a body line that carries only padding bits" do
      # "AA" is the canonical two-character encoding of one zero byte, and "AAA"
      # the canonical three-character encoding of two.
      assert_equal Bytes.new(1, 0_u8), decode_one("-> x\nAA\n").body
      assert_equal Bytes.new(2, 0_u8), decode_one("-> x\nAAA\n").body
    end

    it "rejects a body line with padding in the middle" do
      assert_raises(Age::Error) { decode_one("-> x\nAA==AAAA\n") }
    end

    it "decodes a header line delivered in short reads" do
      arg = "a" * 10_000
      message = Age::Plugin::Reader.new(
        TrickleMessageIO.new(Age::Plugin::Framing.encode("x", [arg]).to_slice, 512)
      ).read_message

      assert_equal "x", message.type
      assert_equal [arg], message.args
    end

    it "rejects a header line larger than the line cap" do
      assert_raises(Age::Error) do
        decode_one("-> #{"a" * (Age::Plugin::MAX_LINE + 1)}\n\n")
      end
    end

    it "decodes a multi-line body delivered one byte at a time" do
      body = Bytes.new(100, 9_u8)
      bytes = Age::Plugin::Framing.encode("x", ["abc"], body).to_slice
      message = Age::Plugin::Reader.new(TrickleMessageIO.new(bytes, 1)).read_message
      assert_equal "x", message.type
      assert_equal ["abc"], message.args
      assert_equal body, message.body
    end

    it "reports a truncated one-byte-at-a-time message as Age::Error" do
      bytes = Age::Plugin::Framing.encode("x", body: Bytes.new(100, 9_u8)).to_slice
      truncated = bytes[0, bytes.size - 3]
      assert_raises(Age::Error) do
        Age::Plugin::Reader.new(TrickleMessageIO.new(truncated, 1)).read_message
      end
    end

    it "only raises Age::Error on hostile input" do
      # Same contract as spec/fuzz_spec.cr: an IndexError or
      # InvalidByteSequenceError escaping would be a parser bug the caller
      # cannot handle. The seed is fixed so a failure reproduces.
      rng = Random.new(0x6167655f706c7567_u64)
      200.times do
        prefix = rng.rand(2) == 0 ? "-> x\n".to_slice : Bytes.empty
        noise = Bytes.new(rng.rand(200)) { rng.rand(256).to_u8 }
        begin
          Age::Plugin::Reader.new(IO::Memory.new(prefix + noise)).read_message
        rescue Age::Error
          # The expected outcome for almost every input.
        rescue ex
          flunk "non-Age::Error escaped: #{ex.class}: #{ex.message}"
        end
      end
    end
  end

  describe "Recipient" do
    it "wraps a file key through recipient-v1" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        expected = Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 3_u8))
        script, capture = write_stub(dir, "plugin", reply(stanza("X25519", ["abc"], expected.body)))
        recipient = Age::Plugin::Recipient.new([script], "age1plugin1test")

        assert_equal expected, recipient.wrap(FILE_KEY)

        sent = File.read(capture)
        assert sent.includes?("-> add-recipient age1plugin1test\n\n"), sent
        assert sent.includes?("-> wrap-file-key\n"), sent
        assert sent.includes?("-> done\n\n"), sent
        assert sent.includes?("-> ok\n\n"), sent
      end
    end

    it "returns every stanza from wrap_all" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        first = Age::Format::Stanza.new("X25519", ["one"], Bytes.new(32, 1_u8))
        second = Age::Format::Stanza.new("tag", ["two"], Bytes.new(16, 2_u8))
        script, _ = write_stub(dir, "plugin", reply(
          stanza("X25519", ["one"], first.body),
          stanza("tag", ["two"], second.body),
        ))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        assert_equal [first, second], recipient.wrap_all(FILE_KEY)
        assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
      end
    end

    it "refuses to mix a plugin post-quantum stanza with an X25519 recipient" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(stanza("mlkem768x25519", ["abc"], Bytes.new(32, 3_u8))))
        pq = Age::Plugin::Recipient.new(script, "age1plugin1test")
        classical = Age::X25519Recipient.new(Age.keygen.public_key)

        assert_raises_message(Age::Error, "stanza cannot be mixed") do
          Age.encrypt("payload", [pq, classical] of Age::Recipient)
        end
        assert_raises_message(Age::Error, "stanza cannot be mixed") do
          Age.encrypt("payload", [classical, pq] of Age::Recipient)
        end
      end
    end

    it "refuses to mix a plugin flagged post-quantum with a classical recipient" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(stanza("plugin-pq", ["abc"], Bytes.new(32, 3_u8))))
        pq = Age::Plugin::Recipient.new(script, "age1plugin1test", postquantum: true)
        classical = Age::X25519Recipient.new(Age.keygen.public_key)

        assert_raises_message(Age::Error, "recipient cannot be mixed") do
          Age.encrypt("payload", [pq, classical] of Age::Recipient)
        end
        assert_raises_message(Age::Error, "recipient cannot be mixed") do
          Age.encrypt("payload", [classical, pq] of Age::Recipient)
        end
      end
    end

    it "accepts 128 stanza arguments and rejects 129" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        at_cap = Array.new(Age::Format::MAX_STANZA_ARGS, "a")
        script, _ = write_stub(dir, "plugin", reply(stanza("x", at_cap, Bytes.new(32))))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")
        stanzas = recipient.wrap_all(FILE_KEY)
        assert_equal Age::Format::MAX_STANZA_ARGS, stanzas.first.args.size

        over = Array.new(Age::Format::MAX_STANZA_ARGS + 1, "a")
        script, _ = write_stub(dir, "plugin2", reply(stanza("x", over, Bytes.new(32))))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")
        ex = assert_raises(Age::Error) { recipient.wrap_all(FILE_KEY) }
        assert ex.message.to_s.includes?("too many arguments"), ex.message.to_s
      end
    end

    it "accepts 1024 plugin stanzas and stops at 1025" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        at_cap = Array.new(Age::Format::MAX_STANZAS) { stanza("x", [] of String, Bytes.empty) }
        script, _ = write_stub(dir, "plugin", reply(at_cap))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")
        assert_equal Age::Format::MAX_STANZAS, recipient.wrap_all(FILE_KEY).size

        over = Array.new(Age::Format::MAX_STANZAS + 1) { stanza("x", [] of String, Bytes.empty) }
        script, _ = write_stub(dir, "plugin2", reply(over))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")
        ex = assert_raises(Age::Error) { recipient.wrap_all(FILE_KEY) }
        assert ex.message.to_s.includes?("more than"), ex.message.to_s
      end
    end

    it "stops a plugin whose stanzas exceed the total size cap" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        big = Bytes.new(600 * 1024, 1_u8)
        messages = [stanza("x", [] of String, big), stanza("x", [] of String, big)]
        script, _ = write_stub(dir, "plugin", reply(messages))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap_all(FILE_KEY) }
        assert ex.message.to_s.includes?("exceed"), ex.message.to_s
      end
    end

    it "raises when the plugin returns no stanza" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(Age::Plugin::Message.new("done")))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
      end
    end

    it "raises the plugin's own error message" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        error = Age::Plugin::Message.new("error", [] of String, "no such key".to_slice)
        script, _capture = write_stub(dir, "plugin", reply(error))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
        assert ex.message.to_s.includes?("no such key"), ex.message.to_s
      end
    end

    it "replaces terminal control characters in the plugin's error message" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        hostile = "before\e]52;c;ZZZ\a mid\e[2J \u009b31m del\u007f tab\tnl\nafter"
        error = Age::Plugin::Message.new("error", [] of String, hostile.to_slice)
        script, _capture = write_stub(dir, "plugin", reply(error))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
        text = ex.message.to_s
        assert clean?(text), text.inspect
        ["before", "mid", "31m", "del", "after", "\t", "\n"].each { |s| assert text.includes?(s), text }
      end
    end

    it "replaces terminal control characters in a plugin interaction prompt" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        request = Age::Plugin::Message.new("request-secret", [] of String, "pw\e]0;owned\a:\u009b".to_slice)
        script, _capture = write_stub(dir, "plugin", reply(request))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
        assert clean?(ex.message.to_s), ex.message.to_s.inspect
        assert ex.message.to_s.includes?("owned"), ex.message.to_s
      end
    end

    it "replaces terminal control characters in the stderr tail" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(Age::Plugin::Message.new("done")), exit_code: 3,
          stderr_first: "printf 'visible\\033]52;c;ZZZ\\007 mid\\033[2J \\302\\233 del\\177 end\\n' >&2")
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
        text = ex.message.to_s
        assert clean?(text), text.inspect
        ["visible", "mid", "del", "end"].each { |s| assert text.includes?(s), text }
      end
    end

    it "answers an unknown plugin message with unsupported" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        unknown = Age::Plugin::Message.new("grease-deadbeef")
        stanzas = stanza("X25519", ["abc"], Bytes.new(32, 3_u8))
        script, capture = write_stub(dir, "plugin", reply(unknown, stanzas))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        recipient.wrap(FILE_KEY)
        assert File.read(capture).includes?("-> unsupported\n\n")
      end
    end

    it "refuses an interactive request instead of hanging" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        request = Age::Plugin::Message.new("request-secret", [] of String, "passphrase".to_slice)
        script, _capture = write_stub(dir, "plugin", reply(request))
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
        assert ex.message.to_s.includes?("secret"), ex.message.to_s
      end
    end

    it "reports a nonzero exit with the stderr tail" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(Age::Plugin::Message.new("done")), exit_code: 3, stderr_text: "boom")
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        ex = assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
        assert ex.message.to_s.includes?("3"), ex.message.to_s
        assert ex.message.to_s.includes?("boom"), ex.message.to_s
      end
    end

    it "survives a plugin that writes 1 MiB to stderr and succeeds" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        expected = Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 3_u8))
        script, _ = write_stub(dir, "plugin", reply(stanza("X25519", ["abc"], expected.body)),
          stderr_first: "head -c 1048576 /dev/zero | tr '\\0' 'x' >&2")
        recipient = Age::Plugin::Recipient.new([script], "age1plugin1test")

        result = within_timeout { recipient.wrap(FILE_KEY) }
        assert_equal expected, result
      end
    end

    it "reports the tail, not the head, of a flood of stderr" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(Age::Plugin::Message.new("done")),
          exit_code: 3, stderr_first: "echo HEADMARK >&2; head -c 1048576 /dev/zero | tr '\\0' 'x' >&2",
          stderr_text: "TAILMARK")
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        message = within_timeout do
          recipient.wrap(FILE_KEY)
          "no error"
        rescue ex : Age::Error
          ex.message.to_s
        end
        assert message.includes?("TAILMARK"), message
        refute message.includes?("HEADMARK"), message
      end
    end

    it "rejects a malformed reply" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", "this is not a message\n".to_slice)
        recipient = Age::Plugin::Recipient.new(script, "age1plugin1test")

        assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
      end
    end

    it "raises on a duplicate file key" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(
          Age::Plugin::Message.new("file-key", ["0"], FILE_KEY),
          Age::Plugin::Message.new("file-key", ["0"], FILE_KEY),
        ))
        identity = Age::Plugin::Identity.new(script, "AGE-PLUGIN-TEST-1XYZ")

        assert_raises(Age::Error) { identity.unwrap([] of Age::Format::Stanza) }
      end
    end

    it "reports a plugin killed by a signal" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        reply_path = File.join(dir, "reply")
        File.write(reply_path, reply(Age::Plugin::Message.new("done")))
        script = File.join(dir, "plugin")
        File.write(script, "#!/bin/sh\ncat '#{reply_path}'\ncat > /dev/null\nkill -KILL $$\n")
        File.chmod(script, 0o755)
        identity = Age::Plugin::Identity.new(script, "AGE-PLUGIN-TEST-1XYZ")

        ex = assert_raises(Age::Error) { identity.unwrap([] of Age::Format::Stanza) }
        assert ex.message.to_s.includes?("plugin failed"), ex.message.to_s
      end
    end

    it "does not wait for a child process that keeps the plugin's stderr open" do
      skip "sh is not installed" unless SH
      with_stub_dir do |dir|
        body = Random::Secure.random_bytes(32)
        good, _ = write_stub(dir, "lingering", reply(stanza("age1plugin1xyz", ["v1"], body)),
          stderr_first: "sleep 8 >/dev/null <&- &")
        bad, _ = write_stub(dir, "lingering-error",
          reply(Age::Plugin::Message.new("error", ["internal"], "boom".to_slice)),
          stderr_first: "sleep 8 >/dev/null <&- &")

        started = Time.instant
        stanza = within_timeout { Age::Plugin::Recipient.new([good], "age1plugin1xyz").wrap(FILE_KEY) }
        assert_equal body, stanza.body
        error = assert_raises(Age::Error) do
          within_timeout { Age::Plugin::Recipient.new([bad], "age1plugin1xyz").wrap(FILE_KEY) }
        end
        assert_match(/boom/, error.message.to_s)
        assert started.elapsed < 6.seconds, "took #{started.elapsed}"
      end
    end

    it "caps the plugin's error message" do
      skip "sh is not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "verbose-error",
          reply(Age::Plugin::Message.new("error", ["internal"], ("x" * 500_000).to_slice)))
        error = assert_raises(Age::Error) do
          within_timeout { Age::Plugin::Recipient.new([script], "age1plugin1xyz").wrap(FILE_KEY) }
        end
        assert error.message.to_s.bytesize < 5_000
      end
    end

    it "raises Age::Error on hostile complete replies without hanging" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        sequences = {
          "empty"             => Bytes.empty,
          "truncated header"  => "-> recipient-stanza 0 X25519".to_slice,
          "truncated body"    => "-> recipient-stanza 0 X25519 abc\nAA".to_slice,
          "done only"         => FIXTURE_DONE.to_slice,
          "interaction"       => "-> request-secret\n\n".to_slice,
          "error"             => "-> error\nYm9vbQ\n".to_slice,
          "bad index"         => "-> recipient-stanza 2 X25519 abc\n\n".to_slice,
          "stanza then error" => "-> recipient-stanza 0 X25519 abc\nAAECAwQFBgcICQoLDA0ODw\n-> error\nYm9vbQ\n".to_slice,
          "stanza after done" => (FIXTURE_DONE + "-> recipient-stanza 0 X25519 abc\nAAECAwQFBgcICQoLDA0ODw\n\n").to_slice,
          "malformed framing" => "not a message\n".to_slice,
        }
        sequences.each do |name, reply_bytes|
          script, _ = write_stub(dir, "hostile-#{name.gsub(/\W/, "_")}", reply_bytes)
          recipient = Age::Plugin::Recipient.new([script], "age1plugin1test")
          begin
            within_timeout { recipient.wrap(FILE_KEY) }
            flunk "#{name}: accepted a hostile plugin reply"
          rescue ex : Age::Error
            assert clean?(ex.message.to_s), "#{name}: #{ex.message}"
          rescue ex : Exception
            flunk "#{name}: leaked #{ex.class}: #{ex.message}"
          end
        end
      end
    end

    it "raises when the plugin binary does not exist" do
      recipient = Age::Plugin::Recipient.new(["/nonexistent/age-plugin-nope"], "age1plugin1test")
      assert_raises(Age::Error) { recipient.wrap(FILE_KEY) }
    end

    it "rejects a command with no path" do
      assert_raises(ArgumentError) { Age::Plugin::Recipient.new([] of String, "age1plugin1test") }
    end
  end

  describe "Identity" do
    it "unwraps a file key through identity-v1" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, capture = write_stub(dir, "plugin", reply(
          Age::Plugin::Message.new("file-key", ["0"], FILE_KEY),
          Age::Plugin::Message.new("done"),
        ))
        identity = Age::Plugin::Identity.new([script], "AGE-PLUGIN-TEST-1XYZ")
        header = [Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 1_u8))]

        assert_equal FILE_KEY, identity.unwrap(header)

        sent = File.read(capture)
        assert sent.includes?("-> add-identity AGE-PLUGIN-TEST-1XYZ\n\n"), sent
        assert sent.includes?("-> recipient-stanza 0 X25519 abc\n"), sent
        assert sent.includes?("-> ok\n\n"), sent
      end
    end

    it "returns nil when the plugin has no file key" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(Age::Plugin::Message.new("done")))
        identity = Age::Plugin::Identity.new(script, "AGE-PLUGIN-TEST-1XYZ")

        assert_nil identity.unwrap([Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 1_u8))])
      end
    end

    it "raises on a malformed file-key index" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(
          Age::Plugin::Message.new("file-key", ["1"], FILE_KEY),
          Age::Plugin::Message.new("done"),
        ))
        identity = Age::Plugin::Identity.new(script, "AGE-PLUGIN-TEST-1XYZ")

        assert_raises(Age::Error) { identity.unwrap([] of Age::Format::Stanza) }
      end
    end

    it "raises on a file key of the wrong size" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        script, _ = write_stub(dir, "plugin", reply(
          Age::Plugin::Message.new("file-key", ["0"], Bytes.new(15, 0_u8)),
          Age::Plugin::Message.new("done"),
        ))
        identity = Age::Plugin::Identity.new(script, "AGE-PLUGIN-TEST-1XYZ")

        assert_raises(Age::Error) { identity.unwrap([] of Age::Format::Stanza) }
      end
    end

    it "raises when the plugin reports an error" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        error = Age::Plugin::Message.new("error", [] of String, "wrong key".to_slice)
        script, _ = write_stub(dir, "plugin", reply(error))
        identity = Age::Plugin::Identity.new(script, "AGE-PLUGIN-TEST-1XYZ")

        ex = assert_raises(Age::Error) { identity.unwrap([] of Age::Format::Stanza) }
        assert ex.message.to_s.includes?("wrong key"), ex.message.to_s
      end
    end

    it "raises Age::Error on hostile complete replies without hanging" do
      skip_cli "sh not installed" unless SH
      with_stub_dir do |dir|
        sequences = {
          "empty"               => Bytes.empty,
          "truncated header"    => "-> file-key 0".to_slice,
          "truncated body"      => "-> file-key 0\nAA".to_slice,
          "file key then error" => "-> file-key 0\nAAECAwQFBgcICQoLDA0ODw\n-> error\nYm9vbQ\n".to_slice,
          "file key then junk"  => "-> file-key 0\nAAECAwQFBgcICQoLDA0ODw\nnot a message\n".to_slice,
          "interaction"         => "-> confirm\n\n".to_slice,
          "error"               => "-> error\nYm9vbQ\n".to_slice,
          "malformed framing"   => "not a message\n".to_slice,
        }
        sequences.each do |name, reply_bytes|
          script, _ = write_stub(dir, "hostile-id-#{name.gsub(/\W/, "_")}", reply_bytes)
          identity = Age::Plugin::Identity.new([script], "AGE-PLUGIN-TEST-1XYZ")
          begin
            within_timeout do
              identity.unwrap([Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 1_u8))])
            end
            flunk "#{name}: accepted a hostile plugin reply"
          rescue ex : Age::Error
            assert clean?(ex.message.to_s), "#{name}: #{ex.message}"
          rescue ex : Exception
            flunk "#{name}: leaked #{ex.class}: #{ex.message}"
          end
        end
      end
    end

    it "has a no-match message naming the plugin" do
      identity = Age::Plugin::Identity.new("age-plugin-test", "AGE-PLUGIN-TEST-1XYZ")
      assert_equal "No matching plugin recipient found", identity.no_match_message
    end
  end

  describe "independent fixture" do
    it "wraps a file key from a literal plugin transcript" do
      skip_cli "sh not installed" unless SH
      sh = SH || raise "sh not installed"
      with_stub_dir do |dir|
        capture = File.join(dir, "capture")
        recipient = Age::Plugin::Recipient.new([sh, PLUGIN_FIXTURE, capture], "age1plugin1test")
        expected = Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(16, &.to_u8))

        assert_equal expected, recipient.wrap(FILE_KEY)
        sent = File.read(capture)
        assert sent.includes?("-> add-recipient age1plugin1test\n\n"), sent
        assert sent.includes?("-> wrap-file-key\nAAECAwQFBgcICQoLDA0ODw\n"), sent
        assert sent.includes?("-> done\n\n"), sent
      end
    end

    it "unwraps a file key from a literal plugin transcript" do
      skip_cli "sh not installed" unless SH
      sh = SH || raise "sh not installed"
      with_stub_dir do |dir|
        capture = File.join(dir, "capture")
        identity = Age::Plugin::Identity.new([sh, PLUGIN_FIXTURE, capture], "AGE-PLUGIN-TEST-1XYZ")
        stanza = Age::Format::Stanza.new("X25519", ["abc"], Bytes.new(32, 1_u8))

        assert_equal FILE_KEY, identity.unwrap([stanza])
        sent = File.read(capture)
        assert sent.includes?("-> add-identity AGE-PLUGIN-TEST-1XYZ\n\n"), sent
        assert sent.includes?("-> recipient-stanza 0 X25519 abc\n"), sent
        assert sent.includes?("-> done\n\n"), sent
      end
    end
  end
end
