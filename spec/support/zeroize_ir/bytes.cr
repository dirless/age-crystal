# Byte-slice overload of Age::Secure.zeroize, compiled on its own so the
# volatile memset in the emitted IR belongs to this fixture's call only.
require "../../../src/age/secure"

buf = Bytes.new(32, 0x41_u8)
Age::Secure.zeroize(buf)
