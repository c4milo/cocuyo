//! The buffer a cache is built over, and how many octets a count of answers takes (docs/design.md
//! §16 decision 69, §18, Sizing the memory).
//!
//! The memory is the caller's (CLAUDE.md non-negotiable 2): one buffer of octets, at any
//! alignment. `bytes_for(entries)` is its length for a cache that keeps `entries` answers, and
//! `Cache.init` cuts it into the parts the cache needs. A consumer names none of them. In order:
//!
//! - the scratch a hit reads an entry into;
//! - a header for each entry;
//! - the key index, a power of two at least `keys_per_slot_min` entries a header;
//! - the pool of chunks, `chunks_per_entry_default` an answer and `chunks_per_entry_max` at least,
//!   which takes the rest of the buffer.
//!
//! The count of headers comes back from the length: the largest count whose `bytes_for` fits.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const cache_slot = @import("cache_slot.zig");
const Slot = cache_slot.Slot;
const Scratch = cache_slot.Scratch;
const Key = @import("cache_keys.zig").Key;
const Chunk = @import("cache_chunks.zig").Chunk;

/// Whether a cache keeps `entries` answers: 1 to `limits.slots_max`. A count read at run time is
/// input, so its reader asks this and refuses a bad one itself. `Cache.init` asserts the same
/// bound of the buffer it is handed, which says the caller did.
pub fn entries_valid(entries: usize) bool {
    return entries >= 1 and entries <= limits.slots_max;
}

/// The least key index `slot_count` headers take: `keys_per_slot_min` entries a header, rounded up
/// to a power of two, which the index's mask needs.
pub fn keys_for(slot_count: usize) usize {
    assert(entries_valid(slot_count));
    const key_count = std.math.ceilPowerOfTwoAssert(usize, slot_count * limits.keys_per_slot_min);
    assert(key_count >= slot_count * limits.keys_per_slot_min);
    return key_count;
}

/// The chunks `bytes_for(entries)` gives a cache: `chunks_per_entry_default` an answer, and enough
/// for the longest entry whatever the count.
pub fn chunks_for(entries: usize) usize {
    assert(entries_valid(entries));
    return @max(entries * constants.chunks_per_entry_default, limits.chunks_per_entry_max);
}

/// The scratch, rounded up so that the headers after it start on the parts' alignment.
const scratch_bytes = std.mem.alignForward(usize, @sizeOf(Scratch), constants.memory_alignment);

comptime {
    assert(@alignOf(Scratch) <= constants.memory_alignment);
    assert(@alignOf(Slot) <= constants.memory_alignment);
    assert(@alignOf(Key) <= constants.memory_alignment);
    assert(@alignOf(Chunk) <= constants.memory_alignment);
    assert(@sizeOf(Slot) % @alignOf(Key) == 0);
    assert(@sizeOf(Key) % @alignOf(Chunk) == 0);
}

/// The octets of a buffer that keeps `entries` answers, at any alignment. The compiler can run it,
/// so `[Cache.bytes_for(1024)]u8` declares the memory of a cache of 1,024 answers.
pub fn bytes_for(entries: usize) usize {
    assert(entries_valid(entries));
    return constants.memory_alignment - 1 + scratch_bytes + entries * @sizeOf(Slot) +
        keys_for(entries) * @sizeOf(Key) + chunks_for(entries) * @sizeOf(Chunk);
}

/// Whether `Cache.init` takes a buffer of `memory_bytes` octets: from `bytes_for(1)` to
/// `bytes_for(limits.slots_max)`.
pub fn memory_valid(memory_bytes: usize) bool {
    return memory_bytes >= bytes_for(1) and memory_bytes <= bytes_for(limits.slots_max);
}

/// The count of answers a buffer of `memory_bytes` octets keeps: the largest count whose
/// `bytes_for` fits. `bytes_for` grows with the count, so the count is found a bit at a time,
/// from the highest bit of `slots_max` down.
pub fn entries_for(memory_bytes: usize) usize {
    assert(memory_valid(memory_bytes));
    var entries: usize = 0;
    var bit: usize = std.math.floorPowerOfTwo(usize, limits.slots_max);
    var steps: usize = 0;
    while (bit > 0) : (bit >>= 1) {
        assert(steps <= @bitSizeOf(usize));
        steps += 1;
        const more = entries + bit;
        if (more <= limits.slots_max and bytes_for(more) <= memory_bytes) entries = more;
    }
    assert(entries_valid(entries));
    assert(bytes_for(entries) <= memory_bytes);
    return entries;
}

/// The parts of the caller's buffer.
pub const Parts = struct {
    scratch: *Scratch,
    slots: []Slot,
    keys: []Key,
    chunks: []Chunk,
};

/// Cuts `memory` into its parts. Nothing is written: `Cache.init` writes the scratch, the headers
/// and the key index, and a chunk is written when an entry first needs it.
pub fn cut(memory: []u8) Parts {
    assert(memory_valid(memory.len));
    const entries = entries_for(memory.len);
    const address = @intFromPtr(memory.ptr);
    const start = std.mem.alignForward(usize, address, constants.memory_alignment) - address;
    assert(start < constants.memory_alignment);
    var rest = memory[start..];
    const scratch: *Scratch = @ptrCast(@alignCast(rest[0..@sizeOf(Scratch)]));
    rest = rest[scratch_bytes..];
    const slots: []Slot = @alignCast(std.mem.bytesAsSlice(Slot, rest[0 .. entries * @sizeOf(Slot)]));
    rest = rest[entries * @sizeOf(Slot) ..];
    const key_count = keys_for(entries);
    const keys: []Key = @alignCast(std.mem.bytesAsSlice(Key, rest[0 .. key_count * @sizeOf(Key)]));
    rest = rest[key_count * @sizeOf(Key) ..];
    const chunk_count = rest.len / @sizeOf(Chunk);
    const chunks: []Chunk = @alignCast(std.mem.bytesAsSlice(Chunk, rest[0 .. chunk_count * @sizeOf(Chunk)]));
    assert(chunks.len >= chunks_for(entries));
    assert(slots.len == entries);
    return .{ .scratch = scratch, .slots = slots, .keys = keys, .chunks = chunks };
}

// Tests.

const testing = std.testing;

test "the least key index is a power of two with two entries a slot" {
    const cases = [_][2]usize{ .{ 1, 2 }, .{ 2, 4 }, .{ 3, 8 }, .{ 1024, 2048 }, .{ 16384, 32768 } };
    for (cases) |case| {
        const key_count = keys_for(case[0]);
        try testing.expectEqual(case[1], key_count);
        try testing.expect(std.math.isPowerOfTwo(key_count));
        try testing.expect(key_count >= limits.keys_per_slot_min * case[0]);
        // And the least: half of it would hold fewer than two entries a slot.
        try testing.expect(key_count / 2 < limits.keys_per_slot_min * case[0]);
    }
}

test "a cache keeps one answer to the most a slot index names, and refuses none and one more" {
    try testing.expect(!entries_valid(0));
    try testing.expect(entries_valid(1));
    try testing.expect(entries_valid(1024));
    try testing.expect(entries_valid(16384));
    try testing.expect(!entries_valid(16385));
    try testing.expectEqual(@as(usize, 16384), limits.slots_max);
}

test "the octets of a cache are its scratch, its headers, its keys and its chunks" {
    // Measured and pinned: a header of 32 octets, a key of 8, a chunk of 64 (§16 decision 69).
    try testing.expectEqual(@as(usize, 32), @sizeOf(Slot));
    try testing.expectEqual(@as(usize, 8), @sizeOf(Key));
    try testing.expectEqual(@as(usize, 64), @sizeOf(Chunk));
    try testing.expectEqual(@as(usize, 5056), scratch_bytes);
    // One answer takes the chunks of the longest entry; more take four chunks an answer.
    try testing.expectEqual(limits.chunks_per_entry_max, chunks_for(1));
    try testing.expectEqual(@as(usize, 4096), chunks_for(1024));
    try testing.expectEqual(@as(usize, 7 + 5056 + 32 + 2 * 8 + 83 * 64), bytes_for(1));
    try testing.expectEqual(@as(usize, 7 + 5056 + 1024 * (32 + 2 * 8 + 4 * 64)), bytes_for(1024));
    try testing.expectEqual(@as(usize, 7 + 5056 + 8192 * (32 + 2 * 8 + 4 * 64)), bytes_for(8192));
    try testing.expectEqual(@as(usize, 7 + 5056 + 16384 * (32 + 2 * 8 + 4 * 64)), bytes_for(16384));
}

test "each count comes back from its own octets, and one octet less is one answer less" {
    var entries: usize = 1;
    while (entries <= limits.slots_max) : (entries += 1) {
        try testing.expectEqual(entries, entries_for(bytes_for(entries)));
        if (entries > 1) try testing.expectEqual(entries - 1, entries_for(bytes_for(entries) - 1));
    }
    try testing.expect(!memory_valid(bytes_for(1) - 1));
    try testing.expect(memory_valid(bytes_for(1)));
    try testing.expect(memory_valid(bytes_for(limits.slots_max)));
    try testing.expect(!memory_valid(bytes_for(limits.slots_max) + 1));
}

test "a buffer at each alignment is cut into aligned parts that fit inside it" {
    const entries = 3;
    var memory: [bytes_for(entries) + constants.memory_alignment]u8 align(constants.memory_alignment) = undefined;
    for (0..constants.memory_alignment) |offset| {
        const buffer = memory[offset..][0..bytes_for(entries)];
        const parts = cut(buffer);
        try testing.expectEqual(@as(usize, entries), parts.slots.len);
        try testing.expectEqual(keys_for(entries), parts.keys.len);
        try testing.expectEqual(chunks_for(entries), parts.chunks.len);
        const low = @intFromPtr(buffer.ptr);
        const high = low + buffer.len;
        const scratch = @intFromPtr(parts.scratch);
        try testing.expect(scratch >= low and scratch % constants.memory_alignment == 0);
        try testing.expect(@intFromPtr(parts.slots.ptr) >= scratch + @sizeOf(Scratch));
        try testing.expect(@intFromPtr(parts.slots.ptr) % @alignOf(Slot) == 0);
        try testing.expectEqual(@intFromPtr(parts.slots.ptr) + entries * @sizeOf(Slot), @intFromPtr(parts.keys.ptr));
        try testing.expectEqual(@intFromPtr(parts.keys.ptr) + parts.keys.len * @sizeOf(Key), @intFromPtr(parts.chunks.ptr));
        try testing.expect(@intFromPtr(parts.chunks.ptr) + parts.chunks.len * @sizeOf(Chunk) <= high);
    }
}

test "a buffer longer than a count needs gives the rest to the pool, and no more headers" {
    // Past 20 answers the pool is four chunks an answer, so two chunks more are no header more.
    // Under it the pool is the longest entry's, and spare octets are headers.
    const entries = 100;
    var memory: [bytes_for(entries) + 2 * @sizeOf(Chunk)]u8 align(constants.memory_alignment) = undefined;
    const parts = cut(&memory);
    try testing.expectEqual(@as(usize, entries), parts.slots.len);
    // Aligned already, the buffer gives the seven octets of the worst alignment to the pool too.
    try testing.expectEqual(chunks_for(entries) + 2, parts.chunks.len);
}
