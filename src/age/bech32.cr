module Age
  # Bech32 (BIP-173) for age1... and AGE-SECRET-KEY-1... strings.
  # The charset deliberately contains no '1', which is what makes the
  # separator search a reverse scan safe (see AGENTS.md).
  module Bech32
    CHARSET       = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    UPPER_CHARSET = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
    GENERATOR     = {0x3b6a57b2_u32, 0x26508e6d_u32, 0x1ea119fa_u32, 0x3d4233dd_u32, 0x2a1462b3_u32}

    # BIP-173 caps a bech32 string at 90 characters in total.
    MAX_LENGTH = 90

    CASE_LOWER = 1
    CASE_UPPER = 2
    CASE_MIXED = CASE_LOWER | CASE_UPPER

    # Reverse charset lookup: index is the ASCII byte, value the 5-bit group,
    # -1 for bytes outside the charset.
    REVERSE = begin
      table = StaticArray(Int8, 128).new(-1_i8)
      CHARSET.to_slice.each_with_index { |c, i| table[c] = i.to_i8 }
      table
    end

    # Encodes data under hrp.
    #
    # The HRP must not be empty: `decode` refuses a string with no HRP
    # ("HRP too short"), so an encode that produced one would not round trip.
    #
    # BIP-173 defines the checksum over the lower-case HRP, so a caller that
    # passes `AGE-PLUGIN-X-` must still get a string the reference decoders
    # accept. The checksum is therefore always computed over the lower-case
    # form, and the result keeps the HRP's own case: an all-upper HRP has no
    # lower-case letter left to change, and Bech32 has no mixed case. A caller
    # that wants the age CLI's `AGE-SECRET-KEY-1...` shape can pass the HRP in
    # either case.
    def self.encode(hrp : String, data : Bytes) : String
      raise Age::Error.new("Invalid bech32 HRP: empty") if hrp.empty?
      flags = case_flags(hrp)
      raise Age::Error.new("Invalid bech32 HRP: mixed case") if flags == CASE_MIXED

      lower_hrp = flags == CASE_UPPER ? hrp.downcase : hrp
      five_bit = convertbits(data, 8, 5, pad: true)
      begin
        checksum = create_checksum(lower_hrp, five_bit)

        buf = Bytes.new(hrp.bytesize + 1 + five_bit.size + 6)
        hrp.to_slice.copy_to(buf)
        chars = flags == CASE_UPPER ? UPPER_CHARSET.to_slice.to_unsafe : CHARSET.to_slice.to_unsafe
        index = hrp.bytesize
        buf[index] = 0x31_u8 # '1'
        index += 1
        five_bit.each do |value|
          buf[index] = chars[value]
          index += 1
        end
        checksum.each do |value|
          buf[index] = chars[value]
          index += 1
        end
        String.new(buf)
      ensure
        # five_bit is a second copy of the payload in 5-bit form. The returned
        # string and the caller's data are never touched.
        Secure.zeroize(five_bit)
      end
    end

    # Exact encoded length of a payload of *payload_size* bytes under *hrp*:
    # the HRP, the separator, ceil(payload_size * 8 / 5) data characters, and
    # the six checksum characters. Callers with a fixed payload pass this as
    # `decode`'s `max_length`, so a hostile input is refused before any
    # normalisation, checksum or buffer allocation runs.
    def self.encoded_length(hrp : String, payload_size : Int32) : Int32
      hrp.bytesize + 1 + (payload_size * 8 + 4) // 5 + 6
    end

    # Decodes a bech32 string. `max_length` defaults to the BIP-173 cap of 90
    # characters, which is right for segwit-style strings; the age spec removes
    # that limit for key encodings (a mlkem768x25519 recipient is 1959
    # characters), so callers with a fixed payload pass `encoded_length(hrp,
    # payload_size)` and callers with an open-ended payload pass nil.
    def self.decode(bech : String, max_length : Int32? = MAX_LENGTH) : {String, Bytes}
      lower = normalise(bech, max_length)
      pos = lower.rindex('1')
      raise Age::Error.new("Invalid bech32 string: no separator") unless pos
      raise Age::Error.new("Invalid bech32 string: HRP too short") if pos < 1
      raise Age::Error.new("Invalid bech32 string: too short") if lower.size < pos + 7

      hrp = lower[0...pos]
      data = Bytes.new(lower.size - pos - 1)
      begin
        lower.to_slice.each_with_index do |b, i|
          next if i <= pos
          idx = b < 128 ? REVERSE[b] : -1_i8
          raise Age::Error.new("Invalid bech32 character: #{b.unsafe_chr}") if idx < 0
          data[i - pos - 1] = idx.to_u8!
        end

        raise Age::Error.new("Invalid bech32 checksum") unless polymod(hrp, data) == 1_u32

        {hrp, convertbits(data[0, data.size - 6], 5, 8, pad: false)}
      ensure
        # data is the decoded payload in 5-bit form, checksum included. The
        # bytes returned to the caller come out of convertbits and survive.
        Secure.zeroize(data)
      end
    end

    # Validates the character range and case of a bech32 string and returns the
    # lower-case form. BIP-173 rejects mixed case; all upper or all lower is fine.
    private def self.normalise(bech : String, max_length : Int32?) : String
      raise Age::Error.new("Invalid bech32 string: empty") if bech.empty?
      if limit = max_length
        raise Age::Error.new("Invalid bech32 string: too long") if bech.bytesize > limit
      end
      flags = case_flags(bech)
      raise Age::Error.new("Invalid bech32 string: mixed case") if flags == CASE_MIXED
      flags == CASE_UPPER ? bech.downcase : bech
    end

    # 0 when the string has no letters, otherwise the CASE_* bits that appear.
    private def self.case_flags(bech : String) : Int32
      flags = 0
      bech.to_slice.each do |b|
        raise Age::Error.new("Invalid bech32 character code: #{b}") if b < 33 || b > 126
        flags |= CASE_LOWER if b >= 97 && b <= 122
        flags |= CASE_UPPER if b >= 65 && b <= 90
      end
      flags
    end

    private def self.polymod_step(chk : UInt32, value : UInt32) : UInt32
      top = chk >> 25
      chk = ((chk & 0x1ffffff_u32) << 5) ^ value
      chk ^= GENERATOR[0] if (top & 1) != 0
      chk ^= GENERATOR[1] if (top & 2) != 0
      chk ^= GENERATOR[2] if (top & 4) != 0
      chk ^= GENERATOR[3] if (top & 8) != 0
      chk ^= GENERATOR[4] if (top & 16) != 0
      chk
    end

    # Polymod over hrp_expand(hrp) || data || zeros, without materialising
    # hrp_expand as a separate array.
    private def self.polymod(hrp : String, data : Bytes, zeros : Int32 = 0) : UInt32
      chk = 1_u32
      hrp.each_byte { |c| chk = polymod_step(chk, (c >> 5).to_u32) }
      chk = polymod_step(chk, 0_u32)
      hrp.each_byte { |c| chk = polymod_step(chk, (c & 31).to_u32) }
      data.each { |v| chk = polymod_step(chk, v.to_u32) }
      zeros.times { chk = polymod_step(chk, 0_u32) }
      chk
    end

    private def self.create_checksum(hrp : String, data : Bytes) : Bytes
      pmod = polymod(hrp, data, zeros: 6) ^ 1_u32
      Bytes.new(6) { |i| ((pmod >> (5 * (5 - i))) & 31).to_u8 }
    end

    private def self.convertbits(data : Array(UInt8) | Bytes, frombits : Int32, tobits : Int32, pad : Bool) : Bytes
      acc = 0_u32
      bits = 0
      maxv = (1 << tobits) - 1
      result = Bytes.new(data.size * frombits // tobits + 1)
      n = 0

      data.each do |value|
        acc = ((acc << frombits) | value.to_u32) & 0xffffff_u32
        bits += frombits
        while bits >= tobits
          bits -= tobits
          result[n] = ((acc >> bits) & maxv).to_u8!
          n += 1
        end
      end

      if pad
        if bits > 0
          result[n] = ((acc << (tobits - bits)) & maxv).to_u8!
          n += 1
        end
      else
        if bits >= frombits || ((acc << (tobits - bits)) & maxv) != 0
          raise Age::Error.new("Invalid bech32 padding")
        end
      end

      result[0, n]
    end
  end
end
