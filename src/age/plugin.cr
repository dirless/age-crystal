require "./format"
require "./recipients"
require "./secure"

# Client side of the age plugin protocol.
#
# An age plugin is a binary that speaks one of two state machines over stdin and
# stdout: `recipient-v1` turns a file key into header stanzas, `identity-v1`
# turns header stanzas back into a file key. This file implements the client
# half of both, so a plugin recipient or identity can be driven through the
# same `Recipient` / `Identity` abstractions as the built-in types.
#
# The wire framing is the stanza format of the age header itself, not a
# separate binary encoding: every message is a `-> <type> <args...>` line
# followed by an unpadded base64 body wrapped at 64 columns and terminated by
# a line shorter than 64 columns (possibly empty). Upstream reuses
# `Stanza.Marshal` and `StanzaReader` from its header parser for the protocol,
# see `format.Stanza.Marshal` and `format.StanzaReader.ReadStanza` in
# `internal/format/format.go` and the state machines in
# `plugin/client/client.go` (v1.2.1) or `plugin/client.go` (v1.1.x). Bodies are
# not bincode: no released `FiloSottile/age` version has shipped a bincode
# framed plugin protocol, and every plugin in the wild speaks these lines, so
# that is what `Framing` below implements.
#
# The message sequences, with the client's side first:
#
# ```
# recipient-v1
#   -> add-recipient <recipient encoding>
#   -> grease-<hex>                        (a no-op the plugin must ignore)
#   -> wrap-file-key <16-byte file key>
#   -> done
#   <- recipient-stanza <index> <type> <args...>   (client answers "ok")
#   <- error <message>                             (client answers "ok")
#   <- done
#
# identity-v1
#   -> add-identity <identity encoding>
#   -> grease-<hex>
#   -> recipient-stanza 0 <type> <args...>         (one per header stanza)
#   -> done
#   <- file-key 0 <16-byte file key>               (client answers "ok")
#   <- error <message>                             (client answers "ok")
#   <- done
# ```
#
# Any other message in the request/response phase is answered with
# `unsupported`. The plugin may also ask the user for input with `msg`,
# `request-secret`, `request-public`, or `confirm`. This client has no user
# interface, so it answers those with `fail` and raises `Age::Error`: a plugin
# that needs a passphrase or a confirmation prompt cannot be used through these
# classes unattended, and the error names the interaction that was refused.
module Age
  module Plugin
    # Longest header line accepted from a plugin. The longest legitimate one is
    # a hybrid plugin recipient encoding (a few kilobytes of Bech32), so 16 KiB
    # leaves plenty of room while still bounding the buffer.
    MAX_LINE = 1 << 14

    # Cap on a decoded message body. Plugin messages carry a file key (16
    # bytes) or one stanza body, so a megabyte is generous; the cap is what
    # stops a hostile plugin from asking the client to allocate from an
    # attacker-controlled length.
    MAX_MESSAGE = 1 << 20

    # Cap on the total type, argument and body bytes of the recipient stanzas
    # one plugin reply can carry. They all have to fit one age header
    # (`Format::MAX_HEADER_SIZE`) anyway, so anything past that is unwritable;
    # capping while receiving bounds the client's memory when a hostile plugin
    # dribbles out stanzas one valid message at a time.
    MAX_STANZA_BYTES = Format::MAX_HEADER_SIZE

    # Base64 columns and bytes per body line of the age stanza format.
    COLUMNS_PER_LINE = 64
    BYTES_PER_LINE   = COLUMNS_PER_LINE // 4 * 3

    # How much of a plugin's stderr is buffered, and how much of that tail ends
    # up in the raised error.
    STDERR_LIMIT = 1 << 12
    STDERR_TAIL  = 2000

    # How often to check whether a plugin has exited while its stderr is still
    # open, and so how long a leftover child process can delay the result.
    STDERR_GRACE = 250.milliseconds

    # One decoded protocol message.
    record Message, type : String, args : Array(String) = [] of String, body : Bytes = Bytes.empty

    # Encoder and decoder for the stanza framing the plugin protocol uses.
    #
    # Encoding matches Go's `Stanza.Marshal`: a `->` line, then the body as
    # unpadded base64 wrapped at 64 columns, then a final line that is always
    # shorter than 64 columns (an empty line when the body is empty or a
    # multiple of 48 bytes).
    #
    # Decoding is strict. A line that is not exactly `-> <type> [<arg>...]`
    # with printable ASCII tokens, a body line that is not canonical unpadded
    # base64, a body line longer than 64 columns, a body that does not end with
    # a short line, and a body larger than `MAX_MESSAGE` all raise `Age::Error`.
    module Framing
      def self.encode(
        type : String,
        args : Array(String) = [] of String,
        body : Bytes = Bytes.empty,
      ) : String
        io = IO::Memory.new
        write(io, type, args, body)
        io.to_s
      end

      def self.write(
        io : IO,
        type : String,
        args : Array(String) = [] of String,
        body : Bytes = Bytes.empty,
      ) : Nil
        validate_token(type)
        args.each { |arg| validate_token(arg) }

        io << "-> " << type
        args.each { |arg| io << ' ' << arg }
        io << '\n'
        write_body(io, body)
        io.flush
      end

      # A stanza type or argument: non-empty printable ASCII with no spaces.
      def self.validate_token(token : String) : Nil
        validate_token(token.to_slice)
      end

      # :ditto:
      def self.validate_token(token : Bytes) : Nil
        raise Error.new("invalid plugin message token: empty") if token.empty?
        token.each do |byte|
          unless byte >= 0x21 && byte <= 0x7e
            raise Error.new("invalid plugin message token: expected printable ASCII without spaces")
          end
        end
        nil
      end

      private def self.write_body(io : IO, body : Bytes) : Nil
        encoded = Format.b64_encode(body)
        if encoded.empty?
          io << '\n'
          return
        end

        start = 0
        while start < encoded.size
          stop = {start + COLUMNS_PER_LINE, encoded.size}.min
          io << encoded[start, stop - start] << '\n'
          start = stop
        end
        # The body must end with a short line, so a body whose last line is
        # exactly 64 columns needs one more (empty) line.
        io << '\n' if encoded.size % COLUMNS_PER_LINE == 0
      end
    end

    # Reads protocol messages from a plugin's stdout.
    #
    # Data is buffered in fixed-size chunks, so a line that never terminates
    # cannot make the reader allocate without bound: it stops at `MAX_LINE`.
    # `max_message` exists so a test can exercise the body cap without feeding
    # a megabyte.
    class Reader
      # Reverse base64 lookup for the strict body decoder: the index is the
      # ASCII byte, the value its six-bit group, 0xff for anything outside the
      # alphabet.
      REVERSE = begin
        table = StaticArray(UInt8, 128).new(0xff_u8)
        Base64Codec::ALPHABET.to_slice.each_with_index { |c, i| table[c] = i.to_u8 }
        table
      end

      def initialize(@io : IO, @max_message : Int32 = MAX_MESSAGE)
        # One line plus its newline has to fit contiguously, so the buffer is
        # sized from the line cap rather than from the read size.
        @buffer = Bytes.new(MAX_LINE + 2)
        @position = 0
        @available = 0
        @eof = false
        @decoded = Bytes.new(BYTES_PER_LINE)
      end

      def read_message : Message
        tokens = split_tokens(read_line("message"))
        unless tokens.size >= 2 && tokens[0] == "->"
          raise Error.new("malformed plugin message: expected a '-> <type>' line")
        end

        Message.new(tokens[1], tokens[2..], read_body)
      end

      # Splits a `-> <type> [<arg>...]` line on single spaces, validating every
      # token. An empty token (two spaces, or a trailing space) is malformed,
      # exactly as Go's `strings.Split` based reader treats it.
      private def split_tokens(line : Bytes) : Array(String)
        tokens = [] of String
        start = 0
        index = 0
        while index <= line.size
          if index == line.size || line[index] == 0x20_u8
            token = line[start, index - start]
            Framing.validate_token(token)
            tokens << String.new(token)
            start = index + 1
          end
          index += 1
        end
        tokens
      end

      private def read_body : Bytes
        body = IO::Memory.new
        loop do
          line = read_line("body")
          if line.size > COLUMNS_PER_LINE
            raise Error.new("malformed plugin message: body line is longer than #{COLUMNS_PER_LINE} columns")
          end
          line.each do |byte|
            unless byte >= 0x21 && byte <= 0x7e
              raise Error.new("malformed plugin message: non-printable byte in a body line")
            end
          end

          decoded = decode_body_line(line)
          body.write(@decoded[0, decoded])
          if body.size > @max_message
            raise Error.new("plugin message body exceeds #{@max_message} bytes")
          end
          break if decoded < BYTES_PER_LINE
        end
        body.to_slice
      end

      # Strict unpadded base64, decoded into @decoded, whose length is returned.
      # The checks are the ones a re-encode comparison used to make: no padding,
      # nothing outside the alphabet, no length an encoder cannot produce, and
      # no non-zero trailing bits.
      private def decode_body_line(line : Bytes) : Int32
        size = line.size
        raise Error.new("malformed plugin message: body line is not canonical unpadded base64") if size % 4 == 1

        decoded = @decoded
        index = 0
        written = 0
        full = size - size % 4
        while index < full
          first = value_of(line[index])
          second = value_of(line[index + 1])
          third = value_of(line[index + 2])
          fourth = value_of(line[index + 3])
          decoded[written] = (first << 2) | (second >> 4)
          decoded[written + 1] = ((second & 0x0f) << 4) | (third >> 2)
          decoded[written + 2] = ((third & 0x03) << 6) | fourth
          index += 4
          written += 3
        end

        case size - index
        when 2
          first = value_of(line[index])
          second = value_of(line[index + 1])
          raise Error.new("malformed plugin message: body line is not canonical unpadded base64") unless (second & 0x0f) == 0
          decoded[written] = (first << 2) | (second >> 4)
          written += 1
        when 3
          first = value_of(line[index])
          second = value_of(line[index + 1])
          third = value_of(line[index + 2])
          raise Error.new("malformed plugin message: body line is not canonical unpadded base64") unless (third & 0x03) == 0
          decoded[written] = (first << 2) | (second >> 4)
          decoded[written + 1] = ((second & 0x0f) << 4) | (third >> 2)
          written += 2
        end
        written
      end

      private def value_of(byte : UInt8) : UInt8
        value = byte < 128 ? REVERSE.unsafe_fetch(byte) : 0xff_u8
        raise Error.new("malformed plugin message: body line is not canonical unpadded base64") if value == 0xff_u8
        value
      end

      # The next line, as a view into the internal buffer. The view is valid
      # until the next line is read, so a caller that keeps it copies it once.
      private def read_line(kind : String) : Bytes
        start = @position
        loop do
          index = @position
          limit = @available
          while index < limit && @buffer[index] != 0x0a_u8
            index += 1
          end

          if index < limit
            if index - start > MAX_LINE
              raise Error.new("malformed plugin message: #{kind} line is longer than #{MAX_LINE} bytes")
            end
            line = @buffer[start, index - start]
            @position = index + 1
            return line
          end

          if limit - start > MAX_LINE
            raise Error.new("malformed plugin message: #{kind} line is longer than #{MAX_LINE} bytes")
          end

          # Move the partial line to the front and refill behind it, so the
          # whole line is contiguous in the buffer.
          length = limit - start
          length.times { |offset| @buffer[offset] = @buffer[start + offset] }
          start = 0
          @available = length
          @position = length
          break if @eof

          read = begin
            @io.read(@buffer[@available..])
          rescue ex : IO::Error
            raise Error.new("failed to read from the plugin: #{ex.message}")
          end
          if read == 0
            @eof = true
            break
          end
          @available += read
        end

        raise Error.new("plugin closed the connection while a #{kind} line was expected")
      end
    end

    # The pipes to one running plugin, and the framing over them.
    private class Connection
      def initialize(@input : IO, @output : IO)
        @reader = Reader.new(@output)
      end

      def write(type : String, args : Array(String) = [] of String, body : Bytes = Bytes.empty) : Nil
        Framing.write(@input, type, args, body)
      rescue ex : IO::Error
        raise Error.new("failed to write to the plugin: #{ex.message}")
      end

      def read : Message
        @reader.read_message
      end

      # Closes the plugin's stdin, which is the only way the plugin learns the
      # exchange is over when it is waiting for more messages.
      def close_input : Nil
        @input.close
      rescue IO::Error
        # Already closed, or the plugin is gone. Either way there is nothing
        # left to close.
        nil
      end
    end

    # Owns one plugin process: starting it, draining its stderr, and reaping it
    # on both the success and the failure path.
    private class Session
      getter connection : Connection

      @process : Process
      @stderr : Channel(String)
      @closed : Bool

      def initialize(command : String, args : Array(String), state_machine : String)
        raise ArgumentError.new("plugin command must not be empty") if command.empty?

        argv = [command]
        argv.concat(args)
        argv << "--age-plugin=#{state_machine}"

        @process = begin
          Process.new(
            argv,
            input: Process::Redirect::Pipe,
            output: Process::Redirect::Pipe,
            error: Process::Redirect::Pipe,
          )
        rescue ex : IO::Error
          raise Error.new("couldn't start plugin #{command.inspect}: #{ex.message}")
        end

        # Buffered, so the drain fiber can always finish even when nobody waits
        # for its text any more.
        @stderr = Channel(String).new(1)
        @closed = false
        # A plugin that logs to stderr must not block on a full pipe while the
        # client is waiting on stdout, so stderr is drained concurrently.
        spawn { @stderr.send(drain_stderr(@process.error)) }
        @connection = Connection.new(@process.input, @process.output)
      end

      # Ends a successful exchange: closes stdin, waits for the plugin, and
      # raises if it exited nonzero.
      def finish : Nil
        return if @closed
        @closed = true
        @connection.close_input
        stderr = collect_stderr
        status = @process.wait
        return if status.success?

        raise Error.new("plugin failed#{exit_detail(status)}#{stderr_suffix(stderr)}")
      end

      # Ends a failed exchange: closes stdin, kills and reaps the plugin, and
      # wraps `ex` into the `Age::Error` that the caller sees.
      def abort(ex : Exception) : Error
        message = ex.is_a?(Error) ? ex.message : "plugin exchange failed: #{ex.message}"
        return Error.new(message) if @closed

        @closed = true
        @connection.close_input
        begin
          @process.terminate(graceful: false) if @process.exists?
        rescue
          # The plugin is already gone; wait below still reaps it.
        end
        stderr = collect_stderr
        status = @process.wait
        Error.new("#{message}#{exit_detail(status)}#{stderr_suffix(stderr)}")
      end

      # The stderr text, once the pipe reaches EOF or the plugin is gone. EOF
      # alone is not enough to wait for: a child the plugin left running (an
      # agent it started, say) inherits the pipe and can hold it open long after
      # the plugin itself exited or was killed.
      private def collect_stderr : String
        exited = false
        loop do
          select
          when text = @stderr.receive
            return text
          when timeout(STDERR_GRACE)
            # One more round after the exit, for output already in the pipe.
            break if exited
            exited = @process.terminated?
          end
        end

        # Closing our end wakes the drain fiber, which hands over what it has.
        @process.error.close
        select
        when text = @stderr.receive
          text
        when timeout(STDERR_GRACE)
          ""
        end
      end

      # Reads to EOF so a chatty plugin never blocks on a full pipe, but keeps
      # only the last STDERR_LIMIT bytes (a ring buffer, so memory stays fixed).
      private def drain_stderr(io : IO) : String
        ring = Bytes.new(STDERR_LIMIT)
        chunk = Bytes.new(4096)
        total = 0_u64
        begin
          loop do
            read = io.read(chunk)
            break if read == 0
            read.times do |i|
              ring[(total % STDERR_LIMIT).to_i] = chunk[i]
              total &+= 1
            end
          end
        rescue IO::Error
          # The pipe was closed under us while draining; keep what we have.
        end
        kept = Math.min(total, STDERR_LIMIT.to_u64).to_i
        start = total > STDERR_LIMIT ? (total % STDERR_LIMIT).to_i : 0
        tail = Bytes.new(kept) { |i| ring[(start + i) % STDERR_LIMIT] }
        String.new(tail).scrub
      end

      private def exit_detail(status : Process::Status) : String
        if code = status.exit_code?
          code == 0 ? "" : " (exit status #{code})"
        else
          " (#{status})"
        end
      end

      private def stderr_suffix(text : String) : String
        text = text.strip
        return "" if text.empty?
        if text.bytesize > STDERR_TAIL
          text = String.new(text.to_slice[text.bytesize - STDERR_TAIL, STDERR_TAIL]).scrub
        end
        ": #{MessageText.sanitize(text)}"
      end
    end

    # A recipient served by a plugin binary.
    #
    # `argv` is the plugin command and any flags it needs; this class appends
    # `--age-plugin=recipient-v1`. The plugin runs in the caller's working
    # directory with stdin, stdout, and stderr as pipes, and is never invoked
    # through a shell.
    #
    # `recipient` is the plugin recipient encoding (`age1name1...`) that is sent
    # to the plugin, exactly as a user would type it.
    #
    # `#wrap` returns the single stanza the plugin produced. A plugin may return
    # several stanzas for one file key (for example one per hardware key it
    # tried), and `Age::Recipient#wrap` can only express one, so `#wrap` raises
    # in that case instead of dropping the rest; use `#wrap_all` to receive
    # every stanza and write them all into the header. Dropping stanzas would
    # produce a header the plugin's identity cannot necessarily decrypt.
    #
    # *postquantum* marks every stanza this recipient produces as post-quantum
    # for the mixing check. Plugin stanza types cannot be classified by name,
    # and an unknown type counts as classical unless this flag is set, so a
    # plugin that wraps for a post-quantum recipient has to say so here.
    # `Age.encrypt` then refuses to mix it with a classical recipient, because
    # that would downgrade the file to the classical stanza.
    class Recipient < Age::Recipient
      getter argv : Array(String)
      getter recipient : String

      def initialize(@argv : Array(String), @recipient : String, @postquantum : Bool = false)
        raise ArgumentError.new("plugin command must not be empty") if @argv.empty?
      end

      def initialize(command : String, @recipient : String, @postquantum : Bool = false)
        initialize([command], @recipient, @postquantum)
      end

      def postquantum? : Bool
        @postquantum
      end

      # Every stanza the plugin wrapped the file key into, in plugin order.
      def wrap_all(file_key : Bytes) : Array(Format::Stanza)
        unless file_key.size == FILE_KEY_SIZE
          raise ArgumentError.new("file key must be #{FILE_KEY_SIZE} bytes")
        end

        # The caller owns file_key, so the copy that goes on the wire is wiped
        # here instead of after the caller's last use.
        wire_key = file_key.dup
        stanzas = [] of Format::Stanza
        received_bytes = 0
        begin
          session = Session.new(@argv[0], @argv[1..], "recipient-v1")
          begin
            connection = session.connection
            connection.write("add-recipient", [@recipient])
            connection.write("grease-#{Random::Secure.hex(4)}")
            connection.write("wrap-file-key", body: wire_key)
            connection.write("done")

            loop do
              message = connection.read
              case message.type
              when "recipient-stanza"
                stanza = recipient_stanza(message)
                # The header writer refuses more stanzas than the format holds,
                # so stop before a hostile plugin grows the parent unbounded.
                if stanzas.size >= Format::MAX_STANZAS
                  raise Error.new("plugin returned more than #{Format::MAX_STANZAS} recipient stanzas")
                end
                received_bytes += stanza.type.bytesize + stanza.body.size + stanza.args.sum(&.bytesize)
                if received_bytes > MAX_STANZA_BYTES
                  raise Error.new("plugin recipient stanzas exceed #{MAX_STANZA_BYTES} bytes in total")
                end
                stanzas << stanza
                connection.write("ok")
              when "error"
                connection.write("ok")
                raise Error.new("plugin error: #{MessageText.body(message)}")
              when "done"
                break
              when "msg", "request-public", "request-secret", "confirm"
                connection.write("fail")
                raise Error.new(MessageText.interaction_error(message))
              else
                connection.write("unsupported")
              end
            end

            session.finish
            raise Error.new("plugin returned no recipient stanzas") if stanzas.empty?
          rescue ex
            raise session.abort(ex)
          end
        ensure
          Secure.zeroize(wire_key)
        end

        stanzas
      end

      # `Age::Recipient#wrap` returns exactly one stanza. Raises `Age::Error`
      # when the plugin produced zero or several, and points the caller at
      # `#wrap_all`.
      def wrap(file_key : Bytes) : Format::Stanza
        stanzas = wrap_all(file_key)
        if stanzas.size != 1
          raise Error.new(
            "plugin returned #{stanzas.size} recipient stanzas; Age::Recipient#wrap needs exactly one, " \
            "use Age::Plugin::Recipient#wrap_all to keep them all"
          )
        end
        stanzas[0]
      end

      private def recipient_stanza(message : Message) : Format::Stanza
        raise Error.new("malformed recipient-stanza: expected an index and a type") if message.args.size < 2
        # The type plus the arguments must fit one header line, which the
        # writer caps at MAX_STANZA_ARGS arguments.
        raise Error.new("malformed recipient-stanza: too many arguments") if message.args.size > Format::MAX_STANZA_ARGS + 2
        index = message.args[0].to_i?
        raise Error.new("malformed recipient-stanza: invalid index") unless index
        unless index == 0
          raise Error.new("malformed recipient-stanza: unexpected file index #{index}")
        end
        Format::Stanza.new(message.args[1], message.args[2..], message.body)
      end
    end

    # An identity served by a plugin binary.
    #
    # `argv` is the plugin command and any flags it needs; this class appends
    # `--age-plugin=identity-v1`. `identity` is the plugin identity encoding
    # (`AGE-PLUGIN-NAME-1...`) that is sent to the plugin.
    #
    # `#unwrap` mirrors `Identity#unwrap`: it returns the file key the plugin
    # produced, or nil when the plugin finished without one (no stanza was
    # addressed to it). A plugin that reports an error raises `Age::Error`, as
    # does a plugin that asks for user interaction, because there is no user
    # interface to answer it.
    class Identity < Age::Identity
      getter argv : Array(String)
      getter identity : String

      def initialize(@argv : Array(String), @identity : String)
        raise ArgumentError.new("plugin command must not be empty") if @argv.empty?
      end

      def initialize(command : String, @identity : String)
        initialize([command], @identity)
      end

      def no_match_message : String
        "No matching plugin recipient found"
      end

      def unwrap(stanzas : Array(Format::Stanza)) : Bytes?
        file_key = nil
        session = Session.new(@argv[0], @argv[1..], "identity-v1")
        begin
          connection = session.connection
          connection.write("add-identity", [@identity])
          connection.write("grease-#{Random::Secure.hex(4)}")
          stanzas.each do |stanza|
            connection.write("recipient-stanza", ["0", stanza.type] + stanza.args, stanza.body)
          end
          connection.write("done")

          loop do
            message = connection.read
            case message.type
            when "file-key"
              raise Error.new("plugin returned a duplicate file key") if file_key
              file_key = parse_file_key(message)
              connection.write("ok")
            when "error"
              connection.write("ok")
              raise Error.new("plugin error: #{MessageText.body(message)}")
            when "done"
              break
            when "msg", "request-public", "request-secret", "confirm"
              connection.write("fail")
              raise Error.new(MessageText.interaction_error(message))
            else
              connection.write("unsupported")
            end
          end

          session.finish
        rescue ex
          Secure.zeroize(file_key) if file_key
          raise session.abort(ex)
        end

        file_key
      end

      private def parse_file_key(message : Message) : Bytes
        unless message.args.size == 1
          raise Error.new("malformed file-key stanza: expected an index")
        end
        index = message.args[0].to_i?
        raise Error.new("malformed file-key stanza: invalid index") unless index
        raise Error.new("malformed file-key stanza: unexpected file index #{index}") unless index == 0
        if message.body.size != FILE_KEY_SIZE
          raise Error.new("plugin returned a #{message.body.size}-byte file key, expected #{FILE_KEY_SIZE}")
        end
        message.body
      end
    end

    # Text helpers shared by both state machines, the header parser and the SSH
    # key parsers, which face the same attacker-supplied-string problem. Public
    # within `Age::Plugin` so those error paths can reuse `fragment`; nothing in
    # the plugin protocol exposes it.
    module MessageText
      # Cap on a fragment of a file or key quoted in an error message.
      FRAGMENT_LIMIT = 64

      # Cap on a plugin's own error or prompt text. A body can be a megabyte.
      BODY_LIMIT = 2000

      # An `error` stanza body, made safe to interpolate even when the plugin
      # sent something that is not valid UTF-8.
      def self.body(message : Message) : String
        fragment(String.new(message.body), BODY_LIMIT)
      end

      # `sanitize`, capped at *limit* characters, for untrusted text that ends
      # up in an `Age::Error` message which a caller may log or print.
      def self.fragment(text : String, limit : Int32 = FRAGMENT_LIMIT) : String
        # A character is at most four bytes, so this cut keeps enough of them
        # and spares sanitizing a whole megabyte.
        cut = text.bytesize > limit * 4
        clean = sanitize(cut ? String.new(text.to_slice[0, limit * 4]) : text)
        return clean if !cut && clean.size <= limit
        "#{clean[0, limit]}..."
      end

      # Mirrors Go's `term.Sanitize`: every control character (C0, DEL, C1)
      # except newline and tab becomes U+FFFD, so plugin text cannot carry
      # terminal escape sequences into an `Age::Error` message. Invalid UTF-8
      # also becomes U+FFFD. Newlines are kept, as Go keeps them.
      def self.sanitize(text : String) : String
        String.build(text.bytesize) do |io|
          text.scrub.each_char do |c|
            control = c.ord < 0x20 || c.ord.in?(0x7f..0x9f)
            io << (control && c != '\n' && c != '\t' ? '\uFFFD' : c)
          end
        end
      end

      # The error raised when a plugin asks for an interaction this client
      # cannot perform. The plugin is told `fail` first, as the protocol
      # requires.
      def self.interaction_error(message : Message) : String
        prompt = message.body.empty? ? "" : " (#{body(message)})"
        case message.type
        when "msg"
          "plugin wants to display a message#{prompt}, but this client has no user interface"
        when "request-secret"
          "plugin requested a secret value#{prompt}, but this client has no user interface to answer it"
        when "request-public"
          "plugin requested a public value#{prompt}, but this client has no user interface to answer it"
        else
          "plugin requested a confirmation#{prompt}, but this client has no user interface to answer it"
        end
      end
    end
  end
end
