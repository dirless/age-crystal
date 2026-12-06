module Age
  # Best-effort wiping of buffers that held secrets.
  #
  # Crystal has no volatile store, so an optimizer that can prove a buffer dead
  # is free to drop the writes below; this is a hardening measure, not a
  # guarantee. It is still worth doing because the GC neither moves nor compacts
  # these slices, so without the wipe the bytes sit in a freed heap block until
  # something else happens to reuse it.
  module Secure
    # Overwrites every byte with 0.
    def self.zeroize(bytes : Bytes) : Nil
      # Crystal has no volatile store, so dead-store elimination can still remove
      # this loop: it is the clearest form the language allows, not a barrier.
      ptr = bytes.to_unsafe
      bytes.size.times { |i| ptr[i] = 0_u8 }
      nil
    end

    # Overwrites several slices, so one call can clear a group of related buffers.
    def self.zeroize(*slices : Bytes) : Nil
      slices.each { |slice| zeroize(slice) }
      nil
    end

    # Overwrites a slice of any element type with its zero value, for buffers
    # that are not byte slices.
    def self.zeroize(slice : Slice(T)) : Nil forall T
      slice.fill(T.zero)
      nil
    end
  end
end
