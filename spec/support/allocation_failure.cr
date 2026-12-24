# Test-only allocation-failure injection for paths that must wipe secret
# material when a later heap allocation fails.
#
# The Crystal/Boehm allocator has no fault-injection switch, so the `GC`
# wrappers below record allocations in fixed static buffers while armed and
# raise `AllocationFailure::Injected` in place of the matching allocation.
# When not armed the wrappers delegate straight to `LibGC`, exactly like the
# stdlib methods they replace.
module AllocationFailure
  class Injected < Exception
  end

  record Allocation, address : UInt64, size : Int32, atomic : Bool

  MAX_RECORDED          = 256
  SNAPSHOT_BYTES        =  32
  SNAPSHOT_STORAGE_SIZE = MAX_RECORDED * SNAPSHOT_BYTES

  @@armed = false
  @@fail_size = -1_i64
  @@skip = 0
  @@count = 0
  @@addresses = StaticArray(UInt64, MAX_RECORDED).new(0_u64)
  @@sizes = StaticArray(UInt64, MAX_RECORDED).new(0_u64)
  @@atomic = StaticArray(Bool, MAX_RECORDED).new(false)
  @@snapshots = StaticArray(UInt8, SNAPSHOT_STORAGE_SIZE).new(0_u8)

  # Arms injection for the allocation after `skip` matching allocations. With
  # `size`, only allocations of that exact byte size match.
  def self.arm(*, skip : Int32 = 0, size : Int32? = nil) : Nil
    @@fail_size = size ? size.to_i64 : -1_i64
    @@skip = skip
    @@count = 0
    @@armed = true
  end

  def self.disarm : Nil
    @@armed = false
  end

  # Runs the block with injection armed and raises unless the expected
  # `Injected` exception is raised. The recorded allocations remain available.
  def self.expect_failure(*, skip : Int32 = 0, size : Int32? = nil, &) : Nil
    arm(skip: skip, size: size)
    raised = false
    begin
      yield
    rescue Injected
      raised = true
    ensure
      disarm
    end
    raise "expected an injected allocation failure" unless raised
  end

  def self.before_allocate(size : LibC::SizeT, atomic : Bool) : Nil
    return unless @@armed
    return unless @@fail_size < 0 || size.to_i64 == @@fail_size
    if @@skip > 0
      @@skip -= 1
      return
    end
    inject_failure
  end

  def self.record(pointer : Void*, size : LibC::SizeT, atomic : Bool) : Nil
    return unless @@armed
    return if @@count >= MAX_RECORDED
    index = @@count
    @@addresses[index] = pointer.address
    @@sizes[index] = size.to_u64
    @@atomic[index] = atomic
    @@count += 1
  end

  def self.recorded : Array(Allocation)
    result = Array(Allocation).new(@@count)
    index = 0
    while index < @@count
      result << Allocation.new(@@addresses[index], @@sizes[index].to_i32, @@atomic[index])
      index += 1
    end
    result
  end

  # The bytes an allocation held at the moment the injected failure fired,
  # before any `ensure` cleanup ran (first `SNAPSHOT_BYTES` bytes at most).
  def self.snapshot_of(index : Int32) : Bytes
    size = Math.min(@@sizes[index].to_i32, SNAPSHOT_BYTES)
    bytes = Bytes.new(size)
    offset = index * SNAPSHOT_BYTES
    byte = 0
    while byte < size
      bytes[byte] = @@snapshots[offset + byte]
      byte += 1
    end
    bytes
  end

  # The bytes an allocation holds now, after cleanup has run.
  def self.live_bytes(index : Int32) : Bytes
    size = @@sizes[index].to_i32
    pointer = Pointer(UInt8).new(@@addresses[index])
    bytes = Bytes.new(size)
    byte = 0
    while byte < size
      bytes[byte] = pointer[byte]
      byte += 1
    end
    bytes
  end

  private def self.inject_failure : NoReturn
    snapshot
    @@armed = false
    raise Injected.new
  end

  private def self.snapshot : Nil
    index = 0
    while index < @@count
      if @@sizes[index] <= SNAPSHOT_BYTES.to_u64
        size = @@sizes[index].to_i32
        pointer = Pointer(UInt8).new(@@addresses[index])
        offset = index * SNAPSHOT_BYTES
        byte = 0
        while byte < SNAPSHOT_BYTES
          @@snapshots[offset + byte] = byte < size ? pointer[byte] : 0_u8
          byte += 1
        end
      end
      index += 1
    end
  end
end

module GC
  # Crystal 1.20 has no `GC.oom`, so fall back to the same print-and-exit it
  # performs on newer versions. Like `GC.oom`, this must not allocate: raising
  # would allocate the exception through this overridden malloc.
  private def self.allocation_failed(size : LibC::SizeT) : NoReturn
    {% if GC.class.has_method?(:oom) %}
      oom(size)
    {% else %}
      Crystal::System.print_error "Out of memory: failed to allocate %llu bytes\n", size
      LibC.exit(1)
    {% end %}
  end

  def self.malloc(size : LibC::SizeT) : Void*
    AllocationFailure.before_allocate(size, false)
    pointer = LibGC.malloc(size)
    allocation_failed(size) if pointer.null? && size != 0
    AllocationFailure.record(pointer, size, false)
    pointer
  end

  def self.malloc_atomic(size : LibC::SizeT) : Void*
    AllocationFailure.before_allocate(size, true)
    pointer = LibGC.malloc_atomic(size)
    allocation_failed(size) if pointer.null? && size != 0
    AllocationFailure.record(pointer, size, true)
    pointer
  end
end
