# Negative control for the zeroization IR check: a plain store loop over a
# dead buffer is non-volatile, so the optimizer eliminates it. The IR grep
# must NOT match this program, proving that the check can fail.
require "../../../src/age/secure"

def plain_zeroize(buf : Bytes) : Nil
  i = 0
  while i < buf.size
    buf[i] = 0_u8
    i += 1
  end
end

buf = StaticArray(UInt8, 32).new(0x41_u8)
plain_zeroize(buf.to_slice)
