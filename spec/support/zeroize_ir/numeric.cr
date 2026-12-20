# Generic numeric-slice overload of Age::Secure.zeroize, compiled on its own
# so a regression to a plain store loop cannot hide behind the Bytes check.
require "../../../src/age/secure"

buf = Slice(UInt32).new(8, 0x41414141_u32)
Age::Secure.zeroize(buf)
