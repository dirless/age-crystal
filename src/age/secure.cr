module Age
  # Wiping of buffers that held secrets.
  #
  # The wipe goes through the LLVM volatile `memset` intrinsic rather than an
  # ordinary store loop, so the optimizer cannot treat the writes as dead and
  # drop them. That closes the hole this module used to document: a plain
  # "loop and store zero" is removable whenever the compiler can prove the
  # buffer is never read again, which is exactly the case for a secret at the
  # end of its lifetime.
  #
  # What is still out of scope, and cannot be fixed from Crystal:
  #
  # - Copies the compiler already made in registers or on the stack (a value
  #   passed by value, a spill, an SSA temporary) are not addressed by a wipe.
  # - The runtime's own buffers are untouched: `String` bodies, `IO::Memory`,
  #   and anything the GC owns survive until reuse. Passphrase handling keeps
  #   the bytes in one slice for this reason, but `String` construction itself
  #   is out of reach.
  # - The GC neither moves nor compacts, so a wiped heap block stays wiped, but
  #   a block that was never wiped is readable until reused.
  #
  # None of that makes the wipe pointless: it removes the plaintext-of-secret
  # window from every buffer this shard owns, which is the part that is under
  # this code's control.
  module Secure
    # Overwrites every byte with 0 using a volatile write.
    def self.zeroize(bytes : Bytes) : Nil
      return if bytes.empty?

      Intrinsics.memset(bytes.to_unsafe.as(Void*), 0_u8, bytes.size.to_u64, true)
      nil
    end

    # A buffer that was never allocated has nothing to wipe. This lets an
    # `ensure` name a local that is assigned inside the `begin` it guards, which
    # Crystal types as nilable, so a raise before the assignment is still safe.
    def self.zeroize(bytes : Nil) : Nil
    end

    # Overwrites several slices, so one call can clear a group of related buffers.
    def self.zeroize(*slices : Bytes?) : Nil
      slices.each { |slice| zeroize(slice) }
      nil
    end

    # Overwrites a slice of a numeric element type (any integer or float
    # width, or a StaticArray nested up to four deep) with zero, for buffers that are not byte slices. Only those types
    # are accepted: their zero value is all-zero bytes, which is what the
    # volatile memset writes. For a reference, union or other non-numeric
    # element type, all-zero bytes would be a null pointer or a bad type id, so
    # the overload is rejected at compile time. The byte count is computed in
    # UInt64, so a slice above 2 GiB does not overflow.
    def self.zeroize(slice : Slice(T)) : Nil forall T
      {%
        elem = T
        [1, 2, 3, 4].each do
          elem = elem.type_vars[0] if elem < StaticArray
        end
        unless elem < Int || elem < Float
          raise "Age::Secure.zeroize only accepts slices of integer or float elements, not Slice(#{T})"
        end
      %}
      return if slice.empty?

      Intrinsics.memset(slice.to_unsafe.as(Void*), 0_u8, slice.size.to_u64 &* sizeof(T).to_u64, true)
      nil
    end
  end
end
