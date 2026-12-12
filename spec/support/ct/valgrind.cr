# Valgrind client requests for the constant-time check, written as inline asm
# so no C library or header is needed. Valgrind recognises a fixed no-op
# instruction sequence on x86-64 (four rotates of %rdi that cancel out, then
# `xchgq %rbx, %rbx`); the request block is a pointer in %rax and the default
# result goes in and out through %rdx. Outside Valgrind the sequence does
# nothing and the result is the default.
module Valgrind
  # Request numbers from valgrind/memcheck.h: the memcheck tool base is
  # ('M' << 24) | ('C' << 16), then MAKE_MEM_NOACCESS, MAKE_MEM_UNDEFINED,
  # MAKE_MEM_DEFINED in that order.
  RUNNING_ON_VALGRIND =     0x1001_u64
  MAKE_MEM_UNDEFINED  = 0x4D430001_u64
  MAKE_MEM_DEFINED    = 0x4D430002_u64

  @[NoInline]
  def self.request(code : UInt64, arg1 : UInt64 = 0_u64, arg2 : UInt64 = 0_u64) : UInt64
    args = StaticArray[code, arg1, arg2, 0_u64, 0_u64, 0_u64]
    result = 0_u64
    pointer = args.to_unsafe
    asm("rolq $$3, %rdi ; rolq $$13, %rdi
         rolq $$61, %rdi ; rolq $$51, %rdi
         xchgq %rbx, %rbx" : "={rdx}"(result) : "{rax}"(pointer), "{rdx}"(result) : "cc", "memory", "rdi", "volatile") # ameba:disable Lint/UnusedExpression
    result
  end

  def self.running? : Bool
    request(RUNNING_ON_VALGRIND) != 0_u64
  end

  # Tells memcheck the bytes hold an undefined (secret) value: from here on, a
  # conditional jump or a memory address that depends on them is reported.
  def self.make_undefined(bytes : Bytes) : Nil
    request(MAKE_MEM_UNDEFINED, bytes.to_unsafe.address, bytes.size.to_u64)
  end

  # Declassifies bytes: a result the algorithm publishes, or a public input.
  def self.make_defined(bytes : Bytes) : Nil
    request(MAKE_MEM_DEFINED, bytes.to_unsafe.address, bytes.size.to_u64)
  end
end
