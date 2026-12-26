//! The pool of chunks that holds the cache's entries (docs/design.md §16 decision 69, §18).
//!
//! An entry is a run of octets at its own length. It goes into chunks of `chunk_bytes`, each a link
//! to the next chunk of the same entry and `chunk_data_bytes` of data. The chunks of an entry are
//! linked and need not be contiguous, so a freed chunk serves any entry and the pool never
//! fragments. A writer takes chunks as it fills them, and a reader follows the links.
//!
//! The pool writes no chunk until an entry needs one. A chunk freed by an eviction goes back first,
//! and a chunk no entry used since the last `reset` only when none is free. So a page of the pool
//! becomes resident when the cache first holds that much, and stays so while the cache holds no
//! more.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("constants.zig");
const limits = @import("limits.zig");

/// No chunk: the end of an entry, and the end of the list of freed chunks.
pub const none: u32 = std.math.maxInt(u32);

/// One chunk of the pool.
pub const Chunk = extern struct {
    next: u32,
    data: [constants.chunk_data_bytes]u8,
};

comptime {
    assert(@sizeOf(Chunk) == constants.chunk_bytes);
}

/// The chunks an entry of `entry_bytes` octets takes: one at least, since every entry holds its
/// key name.
pub fn chunks_of(entry_bytes: usize) u32 {
    assert(entry_bytes >= 1);
    assert(entry_bytes <= limits.entry_bytes_max);
    return @intCast((entry_bytes + constants.chunk_data_bytes - 1) / constants.chunk_data_bytes);
}

pub const Pool = struct {
    chunks: []Chunk,
    /// The first chunk that no entry used since the last `reset`. Every chunk past it is free.
    fresh: u32 = 0,
    /// The chunks evictions freed, linked through `next`.
    freed: u32 = none,
    /// The free chunks: those on the list of freed chunks, and those past `fresh`.
    free_count: u32 = 0,

    pub fn init(chunks: []Chunk) Pool {
        assert(chunks.len >= limits.chunks_per_entry_max);
        assert(chunks.len < none);
        var self: Pool = .{ .chunks = chunks };
        self.reset();
        return self;
    }

    /// Frees every chunk, and writes none of them.
    pub fn reset(self: *Pool) void {
        self.fresh = 0;
        self.freed = none;
        self.free_count = @intCast(self.chunks.len);
    }

    /// Gives back the `count` chunks of the entry that starts at `first`. The entry's last chunk
    /// links to the list, and the list starts at `first`, so one chunk is written.
    pub fn release(self: *Pool, first: u32, count: u32) void {
        assert(count >= 1);
        assert(count <= limits.chunks_per_entry_max);
        var last = first;
        var step: u32 = 1;
        while (step < count) : (step += 1) {
            last = self.chunks[last].next;
            assert(last != none);
        }
        assert(self.chunks[last].next == none);
        self.chunks[last].next = self.freed;
        self.freed = first;
        self.free_count += count;
        assert(self.free_count <= self.chunks.len);
    }

    /// A free chunk, freed ones first. The caller made space for it before.
    fn take(self: *Pool) u32 {
        assert(self.free_count >= 1);
        self.free_count -= 1;
        if (self.freed != none) {
            const index = self.freed;
            self.freed = self.chunks[index].next;
            return index;
        }
        assert(self.fresh < self.chunks.len);
        const index = self.fresh;
        self.fresh += 1;
        return index;
    }
};

/// Writes one entry of a length known before, into chunks it takes from the pool as it fills them,
/// or over the chunks of an entry that the pool holds already. It writes through a window: the
/// octets of the current chunk still to write, to the chunk's end, or to the entry's end in its
/// last chunk. A field inside the window costs one compare (docs/design.md §11).
pub const Writer = struct {
    pool: *Pool,
    first: u32,
    current: u32,
    /// The octets of the current chunk still to write.
    window: []u8,
    /// Octets of the entry past the window.
    beyond: usize,
    /// Whether the writer follows the links of chunks that the entry holds, and takes none.
    follow: bool = false,

    /// Takes the entry's first chunk. The pool holds `chunks_of(entry_bytes)` free chunks.
    pub fn init(pool: *Pool, entry_bytes: usize) Writer {
        assert(pool.free_count >= chunks_of(entry_bytes));
        const first = pool.take();
        pool.chunks[first].next = none;
        return start(pool, first, entry_bytes, false);
    }

    /// A writer over the chunks of the entry that starts at `first`. The entry holds exactly
    /// `chunks_of(entry_bytes)` chunks, so the writer takes no chunk and links none: a put in place
    /// writes over its own chunks when the new entry takes as many (docs/design.md §11).
    pub fn over(pool: *Pool, first: u32, entry_bytes: usize) Writer {
        assert(first < pool.chunks.len);
        return start(pool, first, entry_bytes, true);
    }

    fn start(pool: *Pool, first: u32, entry_bytes: usize, follow: bool) Writer {
        assert(entry_bytes >= 1 and entry_bytes <= limits.entry_bytes_max);
        const length = @min(entry_bytes, constants.chunk_data_bytes);
        return .{
            .pool = pool,
            .first = first,
            .current = first,
            .window = pool.chunks[first].data[0..length],
            .beyond = entry_bytes - length,
            .follow = follow,
        };
    }

    /// Octets of the entry still to write.
    pub fn left(self: *const Writer) usize {
        return self.window.len + self.beyond;
    }

    /// Passes over the next `length` octets of an entry that a writer `over` writes. They hold
    /// what the new entry holds there already, so nothing is written.
    pub fn skip(self: *Writer, length: usize) void {
        assert(self.follow);
        assert(length <= self.left());
        var rest = length;
        var steps: usize = 0;
        while (rest > 0) : (steps += 1) {
            assert(steps <= limits.chunks_per_entry_max);
            if (self.window.len == 0) self.advance();
            const part = @min(self.window.len, rest);
            self.window = self.window[part..];
            rest -= part;
        }
    }

    pub fn write(self: *Writer, bytes: []const u8) void {
        assert(bytes.len <= self.left());
        var rest = bytes;
        var steps: usize = 0;
        while (rest.len > 0) : (steps += 1) {
            assert(steps <= limits.chunks_per_entry_max);
            if (self.window.len == 0) self.advance();
            const length = @min(self.window.len, rest.len);
            @memcpy(self.window[0..length], rest[0..length]);
            self.window = self.window[length..];
            rest = rest[length..];
        }
    }

    pub inline fn byte(self: *Writer, value: u8) void {
        self.int(u8, value);
    }

    pub inline fn int(self: *Writer, comptime T: type, value: T) void {
        var bytes: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &bytes, value, .little);
        self.array(bytes.len, &bytes);
    }

    /// Writes `bytes`, whose length the compiler knows. Inside the window, the common case, the
    /// copy is a few loads and stores: `write` calls `memcpy` for a length known at run time,
    /// and that call cost more than the octets of a field. This function, `byte` and `int`, and
    /// the reader's three, are `inline`: as calls, each with a stack guard, they cost a hot hit
    /// 8 ns more on an M1 Pro (docs/design.md §11, the cache since §16 decision 69).
    pub inline fn array(self: *Writer, comptime length: usize, bytes: *const [length]u8) void {
        assert(length >= 1);
        if (length > self.window.len) return self.write(bytes);
        self.window[0..length].* = bytes.*;
        self.window = self.window[length..];
    }

    /// The entry's first chunk, once every octet of it is written.
    pub fn finish(self: *const Writer) u32 {
        assert(self.left() == 0);
        assert(self.pool.chunks[self.current].next == none);
        return self.first;
    }

    /// Moves the window to the entry's next chunk, once the current one is written whole.
    fn advance(self: *Writer) void {
        assert(self.window.len == 0);
        assert(self.beyond > 0);
        if (self.follow) {
            // The entry's next chunk: it holds one more, since its chunks fit the new length.
            self.current = self.pool.chunks[self.current].next;
            assert(self.current < self.pool.chunks.len);
        } else {
            const next = self.pool.take();
            self.pool.chunks[next].next = none;
            self.pool.chunks[self.current].next = next;
            self.current = next;
        }
        const length = @min(self.beyond, constants.chunk_data_bytes);
        self.window = self.pool.chunks[self.current].data[0..length];
        self.beyond -= length;
    }
};

/// Reads one entry, in order, from its first chunk, through a window as the writer writes it.
pub const Reader = struct {
    chunks: []const Chunk,
    current: u32,
    /// The octets of the current chunk still to read.
    window: []const u8,
    /// Octets of the entry past the window.
    beyond: usize,

    pub fn init(chunks: []const Chunk, first: u32, entry_bytes: usize) Reader {
        assert(first < chunks.len);
        assert(entry_bytes >= 1 and entry_bytes <= limits.entry_bytes_max);
        const length = @min(entry_bytes, constants.chunk_data_bytes);
        return .{
            .chunks = chunks,
            .current = first,
            .window = chunks[first].data[0..length],
            .beyond = entry_bytes - length,
        };
    }

    /// Octets of the entry still to read.
    pub fn left(self: *const Reader) usize {
        return self.window.len + self.beyond;
    }

    /// The next `out.len` octets of the entry, which holds them: the format says how long each
    /// part is, and an entry that disagrees is a programmer error. Inside the window, the common
    /// case, they are one copy.
    pub fn read(self: *Reader, out: []u8) void {
        assert(out.len <= self.left());
        if (out.len <= self.window.len) {
            @memcpy(out, self.window[0..out.len]);
            self.window = self.window[out.len..];
            return;
        }
        var rest = out;
        var steps: usize = 0;
        while (rest.len > 0) : (steps += 1) {
            assert(steps <= limits.chunks_per_entry_max);
            const part = self.next_part(rest.len);
            @memcpy(rest[0..part.len], part);
            rest = rest[part.len..];
        }
    }

    pub inline fn byte(self: *Reader) u8 {
        return self.int(u8);
    }

    pub inline fn int(self: *Reader, comptime T: type) T {
        const bytes = self.array(@sizeOf(T));
        return std.mem.readInt(T, &bytes, .little);
    }

    /// The next `length` octets, a length the compiler knows: in place inside the window, and
    /// through `read` across a link (`Writer.array` says why).
    pub inline fn array(self: *Reader, comptime length: usize) [length]u8 {
        assert(length >= 1);
        if (length > self.window.len) {
            var bytes: [length]u8 = undefined;
            self.read(&bytes);
            return bytes;
        }
        const bytes = self.window[0..length].*;
        self.window = self.window[length..];
        return bytes;
    }

    /// Whether the next `name.len` octets are `name`, whatever the case of its letters (RFC 1035
    /// §2.3.3, as clarified by RFC 4343 §3). The entry holds them folded.
    pub fn equal_folded(self: *Reader, name: []const u8) bool {
        assert(name.len <= core.limits.name_bytes_max);
        var rest = name;
        var steps: usize = 0;
        while (rest.len > 0) : (steps += 1) {
            assert(steps <= limits.chunks_per_entry_max);
            const part = self.next_part(rest.len);
            if (!core.wire_equal(part, rest[0..part.len])) return false;
            rest = rest[part.len..];
        }
        return true;
    }

    /// The octets of the window, `wanted` at most, which the reader then stands past. It is
    /// `inline`: as a call it cost a hot hit 3 ns more.
    inline fn next_part(self: *Reader, wanted: usize) []const u8 {
        assert(wanted >= 1 and wanted <= self.left());
        if (self.window.len == 0) self.step();
        const part = self.window[0..@min(self.window.len, wanted)];
        self.window = self.window[part.len..];
        return part;
    }

    /// Moves the window to the entry's next chunk, once the current one is read whole.
    fn step(self: *Reader) void {
        assert(self.window.len == 0);
        assert(self.beyond > 0);
        self.current = self.chunks[self.current].next;
        assert(self.current < self.chunks.len);
        const length = @min(self.beyond, constants.chunk_data_bytes);
        self.window = self.chunks[self.current].data[0..length];
        self.beyond -= length;
    }
};

// Tests.

const testing = std.testing;

/// The pool's least length, which `Pool.init` asserts.
const pool_chunks = limits.chunks_per_entry_max;

fn pattern(out: []u8) void {
    for (out, 0..) |*octet, index| octet.* = @truncate(index);
}

test "an entry longer than one chunk comes back whole, across its links" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    var entry: [constants.chunk_data_bytes * 2 + 1]u8 = undefined;
    pattern(&entry);
    var writer = Writer.init(&pool, entry.len);
    writer.write(entry[0..1]);
    writer.write(entry[1..]);
    const first = writer.finish();
    try testing.expectEqual(@as(u32, pool_chunks - 3), pool.free_count);
    var back: [entry.len]u8 = undefined;
    var reader = Reader.init(&chunks, first, entry.len);
    reader.read(back[0..constants.chunk_data_bytes]);
    reader.read(back[constants.chunk_data_bytes..]);
    try testing.expectEqualSlices(u8, &entry, &back);
    try testing.expectEqual(@as(usize, 0), reader.left());
}

test "an entry of exactly one chunk's data takes one chunk" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    try testing.expectEqual(@as(u32, 1), chunks_of(constants.chunk_data_bytes));
    try testing.expectEqual(@as(u32, 2), chunks_of(constants.chunk_data_bytes + 1));
    var entry: [constants.chunk_data_bytes]u8 = undefined;
    pattern(&entry);
    var writer = Writer.init(&pool, entry.len);
    writer.write(&entry);
    _ = writer.finish();
    try testing.expectEqual(@as(u32, 1), pool.fresh);
    try testing.expectEqual(@as(u32, pool_chunks - 1), pool.free_count);
}

test "a freed chunk is taken before one no entry used" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    const entry: [constants.chunk_data_bytes + 1]u8 = @splat(7);
    var first_writer = Writer.init(&pool, entry.len);
    first_writer.write(&entry);
    const first = first_writer.finish();
    var second_writer = Writer.init(&pool, 1);
    second_writer.byte(9);
    _ = second_writer.finish();
    try testing.expectEqual(@as(u32, 3), pool.fresh);
    pool.release(first, chunks_of(entry.len));
    try testing.expectEqual(@as(u32, pool_chunks - 1), pool.free_count);
    // The two chunks the first entry freed serve the next entry, and no fresh chunk is touched.
    var third_writer = Writer.init(&pool, entry.len);
    third_writer.write(&entry);
    _ = third_writer.finish();
    try testing.expectEqual(@as(u32, 3), pool.fresh);
    try testing.expectEqual(none, pool.freed);
    try testing.expectEqual(@as(u32, pool_chunks - 3), pool.free_count);
}

test "a name is equal to the octets an entry holds folded, across a link, whatever its case" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    // A name that starts near the end of the first chunk, so its octets cross the link.
    const lead: [constants.chunk_data_bytes - 3]u8 = @splat(0);
    const folded = (try core.Name.parse("www.example.com")).wire();
    var writer = Writer.init(&pool, lead.len + folded.len);
    writer.write(&lead);
    writer.write(folded);
    const first = writer.finish();
    var upper = try core.Name.parse("WWW.Example.COM");
    var reader = Reader.init(&chunks, first, lead.len + folded.len);
    var skipped: [lead.len]u8 = undefined;
    reader.read(&skipped);
    try testing.expect(reader.equal_folded(upper.wire()));
    upper = try core.Name.parse("www.example.org");
    reader = Reader.init(&chunks, first, lead.len + folded.len);
    reader.read(&skipped);
    try testing.expect(!reader.equal_folded(upper.wire()));
}

test "a field that crosses a link is written and read whole, and the last window ends at the entry" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    // 59 octets, then a `u16` one octet longer than the window, a `u32` and one octet: 66 octets.
    const lead: [constants.chunk_data_bytes - 1]u8 = @splat(3);
    const entry_bytes = lead.len + @sizeOf(u16) + @sizeOf(u32) + 1;
    var writer = Writer.init(&pool, entry_bytes);
    try testing.expectEqual(constants.chunk_data_bytes, writer.window.len);
    writer.write(&lead);
    writer.int(u16, 0x0506);
    // The window of the last chunk holds what is left of the entry, and no more.
    try testing.expectEqual(@as(usize, 5), writer.window.len);
    writer.int(u32, 0x01020304);
    writer.byte(7);
    const first = writer.finish();
    try testing.expectEqual(@as(u8, 6), chunks[first].data[lead.len]);
    try testing.expectEqual(@as(u8, 5), chunks[chunks[first].next].data[0]);
    var reader = Reader.init(&chunks, first, entry_bytes);
    var skipped: [lead.len]u8 = undefined;
    reader.read(&skipped);
    try testing.expectEqualSlices(u8, &lead, &skipped);
    try testing.expectEqual(@as(u16, 0x0506), reader.int(u16));
    try testing.expectEqual(@as(usize, 5), reader.window.len);
    try testing.expectEqual(@as(u32, 0x01020304), reader.int(u32));
    try testing.expectEqual(@as(u8, 7), reader.byte());
    try testing.expectEqual(@as(usize, 0), reader.left());
}

test "an entry shorter than a chunk is one window, read and written as one slice" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    var writer = Writer.init(&pool, 29);
    try testing.expectEqual(@as(usize, 29), writer.window.len);
    try testing.expectEqual(@as(usize, 0), writer.beyond);
    var entry: [29]u8 = undefined;
    pattern(&entry);
    writer.write(&entry);
    const first = writer.finish();
    var reader = Reader.init(&chunks, first, entry.len);
    try testing.expectEqual(@as(usize, 29), reader.window.len);
    var back: [entry.len]u8 = undefined;
    reader.read(back[0..3]);
    try testing.expectEqual(@as(usize, 26), reader.window.len);
    reader.read(back[3..]);
    try testing.expectEqualSlices(u8, &entry, &back);
    try testing.expectEqual(@as(usize, 0), reader.left());
}

test "the integers of an entry are written and read little-endian" {
    var chunks: [pool_chunks]Chunk = undefined;
    var pool = Pool.init(&chunks);
    var writer = Writer.init(&pool, @sizeOf(u32) + @sizeOf(u16));
    writer.int(u32, 0x01020304);
    writer.int(u16, 0x0506);
    const first = writer.finish();
    try testing.expectEqualSlices(u8, &.{ 4, 3, 2, 1, 6, 5 }, chunks[first].data[0..6]);
    var reader = Reader.init(&chunks, first, @sizeOf(u32) + @sizeOf(u16));
    try testing.expectEqual(@as(u32, 0x01020304), reader.int(u32));
    try testing.expectEqual(@as(u16, 0x0506), reader.int(u16));
}
