//! The tests of the entry's format (`cache_encode.zig`): its length to the octet, and a round trip
//! through the pool for each storage, with and without a chain, the longest entry included.
const std = @import("std");
const testing = std.testing;
const core = @import("core");
const wire = @import("wire");
const Name = core.Name;
const Address = core.Address;
const limits = @import("limits.zig");
const cache_chunks = @import("cache_chunks.zig");
const cache_encode = @import("cache_encode.zig");
const Entry = cache_encode.Entry;
const Scratch = @import("cache_slot.zig").Scratch;

const ttl_seconds: u32 = 300;

/// A pool of the chunks the longest entry takes, and the scratch a hit reads into.
const Rig = struct {
    chunks: [limits.chunks_per_entry_max]cache_chunks.Chunk = undefined,
    scratch: Scratch = .empty,

    /// Writes `entry`, reads it back into the scratch, and gives its length.
    fn round_trip(self: *Rig, entry: *const Entry) usize {
        var pool = cache_chunks.Pool.init(&self.chunks);
        const entry_bytes = cache_encode.bytes_of(entry);
        var writer = cache_chunks.Writer.init(&pool, entry_bytes);
        cache_encode.write(&writer, entry, .write);
        const first = writer.finish();
        const held: cache_encode.Held = .{ .kind = entry.kind, .answered = entry.answers != null, .aliased = entry.chain != null };
        cache_encode.read(&self.chunks, first, entry_bytes, held, &self.scratch);
        std.debug.assert(pool.free_count == self.chunks.len - cache_chunks.chunks_of(entry_bytes));
        std.debug.assert(cache_encode.name_equal(&self.chunks, first, entry_bytes, entry.name));
        return entry_bytes;
    }
};

fn addresses(kind: core.Kind, list: []const Address) wire.Answers {
    var answers = wire.Answers.init(kind);
    for (list, 0..) |address, index| answers.items.addresses[index] = address;
    answers.count = @intCast(list.len);
    answers.ttl_seconds = ttl_seconds;
    return answers;
}

fn expect_same(put: *const wire.Answers, got: *const wire.Answers) !void {
    try testing.expectEqual(put.kind, got.kind);
    try testing.expectEqual(put.count, got.count);
    try testing.expectEqual(put.ttl_seconds, got.ttl_seconds);
    try testing.expectEqual(put.hops_used, got.hops_used);
    try testing.expectEqual(put.aliased, got.aliased);
    try testing.expect(!got.truncated);
    switch (put.kind.storage()) {
        .addresses => for (put.addresses(), got.addresses()) |*a, *b| try testing.expect(a.equal(b)),
        .names => for (put.names(), got.names()) |*a, *b| try testing.expectEqualSlices(u8, a.wire(), b.wire()),
        .rdata => for (0..put.count) |index| {
            const a = put.records().at(index);
            const b = got.records().at(index);
            try testing.expectEqual(a.kind_code, b.kind_code);
            try testing.expectEqual(a.ttl_seconds, b.ttl_seconds);
            try testing.expectEqualSlices(u8, a.rdata, b.rdata);
        },
    }
}

test "an answer of the trace takes 29 octets in one chunk, and two addresses 35" {
    var rig: Rig = .{};
    const trace = try Name.parse("n00042.example.");
    const one = addresses(.a, &.{Address.from_v4(.{ 192, 0, 2, 1 })});
    // A name of 16 octets and its length, the answers' seven octets, and the family and four
    // octets of the address.
    try testing.expectEqual(@as(usize, 29), rig.round_trip(&.{ .name = &trace, .kind = .a, .answers = &one, .ttl_seconds = ttl_seconds, .chain = null }));
    try expect_same(&one, &rig.scratch.answers);
    try testing.expectEqualSlices(u8, trace.wire(), rig.scratch.name.wire());
    const www = try Name.parse("www.example.com.");
    const two = addresses(.a, &.{ Address.from_v4(.{ 192, 0, 2, 1 }), Address.from_v4(.{ 192, 0, 2, 2 }) });
    try testing.expectEqual(@as(usize, 35), rig.round_trip(&.{ .name = &www, .kind = .a, .answers = &two, .ttl_seconds = ttl_seconds, .chain = null }));
    try expect_same(&two, &rig.scratch.answers);
    try testing.expectEqual(@as(u32, 1), cache_chunks.chunks_of(35));
}

test "two addresses through one CNAME take two chunks, and keep the chain's end and its link" {
    var rig: Rig = .{};
    const www = try Name.parse("www.example.com.");
    const end = try Name.parse("www.example.com.cdn.example.net.");
    var aliases: core.Aliases = .{};
    try testing.expect(aliases.append(&www, 60));
    var v4 = addresses(.a, &.{ Address.from_v4(.{ 192, 0, 2, 1 }), Address.from_v4(.{ 192, 0, 2, 2 }) });
    v4.aliased = true;
    v4.hops_used = 1;
    const chain: Entry.Chain = .{ .end = &end, .aliases = &aliases };
    // The answer of 35 octets, then the end's 33 and its length, the count, the link's end and
    // TTL, and its owner's 17 octets.
    const v4_bytes = rig.round_trip(&.{ .name = &www, .kind = .a, .answers = &v4, .ttl_seconds = ttl_seconds, .chain = chain });
    try testing.expectEqual(@as(usize, 35 + 34 + 1 + 6 + 17), v4_bytes);
    try testing.expectEqual(@as(u32, 2), cache_chunks.chunks_of(v4_bytes));
    try expect_same(&v4, &rig.scratch.answers);
    try testing.expectEqualSlices(u8, end.wire(), rig.scratch.canonical.wire());
    try testing.expectEqual(@as(u8, 1), rig.scratch.aliases.count);
    try testing.expectEqualSlices(u8, www.wire(), rig.scratch.aliases.at(0).owner);
    try testing.expectEqual(@as(u32, 60), rig.scratch.aliases.at(0).ttl_seconds);
    var v6 = addresses(.aaaa, &.{ Address.from_v6(@splat(1)), Address.from_v6(@splat(2)) });
    v6.aliased = true;
    v6.hops_used = 1;
    const v6_bytes = rig.round_trip(&.{ .name = &www, .kind = .aaaa, .answers = &v6, .ttl_seconds = ttl_seconds, .chain = chain });
    try testing.expectEqual(v4_bytes + 2 * 12, v6_bytes);
    try testing.expectEqual(@as(u32, 2), cache_chunks.chunks_of(v6_bytes));
    try expect_same(&v6, &rig.scratch.answers);
}

test "a PTR name and a negative with a chain come back as they went in" {
    var rig: Rig = .{};
    const reverse = try Name.parse("1.2.0.192.in-addr.arpa.");
    var ptr = wire.Answers.init(.ptr);
    ptr.items.names[0] = try Name.parse("host.example.");
    ptr.count = 1;
    ptr.ttl_seconds = ttl_seconds;
    _ = rig.round_trip(&.{ .name = &reverse, .kind = .ptr, .answers = &ptr, .ttl_seconds = ttl_seconds, .chain = null });
    try expect_same(&ptr, &rig.scratch.answers);
    // A negative holds no answers: a hit hands out an empty set of the question's type.
    const missing = try Name.parse("missing.example.");
    const end = try Name.parse("end.example.");
    const aliases: core.Aliases = .{};
    _ = rig.round_trip(&.{ .name = &missing, .kind = .mx, .answers = null, .ttl_seconds = ttl_seconds, .chain = .{ .end = &end, .aliases = &aliases } });
    try testing.expectEqual(core.Kind.mx, rig.scratch.answers.kind);
    try testing.expectEqual(@as(u8, 0), rig.scratch.answers.count);
    try testing.expectEqual(@as(u16, 0), rig.scratch.answers.records().used);
    try testing.expectEqualSlices(u8, end.wire(), rig.scratch.canonical.wire());
    try testing.expectEqual(@as(u8, 0), rig.scratch.aliases.count);
}

/// A name of `name_bytes_max` octets: labels of `label_bytes_max` while they fit, the rest in one
/// more, and the root. A label takes its octets and a dot in the text, and its octets and a length
/// octet in wire form, where the root takes one octet more.
fn longest_name(letter: u8) !Name {
    var text: [core.limits.name_bytes_max]u8 = undefined;
    var length: usize = 0;
    var left: usize = core.limits.name_bytes_max - 1;
    while (left > 0) {
        const label: usize = @min(core.limits.label_bytes_max, left - 1);
        @memset(text[length..][0..label], letter);
        text[length + label] = '.';
        length += label + 1;
        left -= label + 1;
    }
    const name = try Name.parse(text[0..length]);
    std.debug.assert(name.len == core.limits.name_bytes_max);
    return name;
}

test "the longest entry is `entry_bytes_max` octets, fills its chunks, and comes back whole" {
    var rig: Rig = .{};
    const name = try longest_name('a');
    var records = wire.Answers.init(.txt);
    const data = core.limits.rdata_bytes_max / core.limits.records_kept_max;
    for (0..core.limits.records_kept_max) |index| {
        records.items.records.refs[index] = .{ .kind_code = 16, .ttl_seconds = @intCast(index), .offset = @intCast(index * data), .len = data };
    }
    for (&records.items.records.bytes, 0..) |*octet, index| octet.* = @truncate(index);
    records.items.records.used = core.limits.rdata_bytes_max;
    records.count = core.limits.records_kept_max;
    records.ttl_seconds = ttl_seconds;
    records.hops_used = core.limits.cname_hops_max;
    records.aliased = true;
    var aliases: core.Aliases = .{};
    for (0..core.limits.cname_hops_max) |index| {
        const owner = try longest_name('b' + @as(u8, @intCast(index)));
        try testing.expect(aliases.append(&owner, @intCast(index)));
    }
    const end = try longest_name('z');
    const entry: Entry = .{ .name = &name, .kind = .txt, .answers = &records, .ttl_seconds = ttl_seconds, .chain = .{ .end = &end, .aliases = &aliases } };
    const entry_bytes = rig.round_trip(&entry);
    try testing.expectEqual(limits.entry_bytes_max, entry_bytes);
    try testing.expectEqual(@as(usize, 4978), limits.entry_bytes_max);
    try testing.expectEqual(@as(usize, 83), limits.chunks_per_entry_max);
    try testing.expectEqual(@as(u32, limits.chunks_per_entry_max), cache_chunks.chunks_of(entry_bytes));
    try expect_same(&records, &rig.scratch.answers);
    try testing.expectEqualSlices(u8, end.wire(), rig.scratch.canonical.wire());
    for (0..core.limits.cname_hops_max) |index| {
        try testing.expectEqualSlices(u8, aliases.at(index).owner, rig.scratch.aliases.at(index).owner);
        try testing.expectEqual(aliases.at(index).ttl_seconds, rig.scratch.aliases.at(index).ttl_seconds);
    }
}

test "a name that differs from the key in its length or one octet is not the key" {
    var rig: Rig = .{};
    const www = try Name.parse("www.example.com.");
    const one = addresses(.a, &.{Address.from_v4(.{ 192, 0, 2, 1 })});
    var pool = cache_chunks.Pool.init(&rig.chunks);
    const entry: Entry = .{ .name = &www, .kind = .a, .answers = &one, .ttl_seconds = ttl_seconds, .chain = null };
    const entry_bytes = cache_encode.bytes_of(&entry);
    var writer = cache_chunks.Writer.init(&pool, entry_bytes);
    cache_encode.write(&writer, &entry, .write);
    const first = writer.finish();
    try testing.expect(cache_encode.name_equal(&rig.chunks, first, entry_bytes, &(try Name.parse("WWW.EXAMPLE.COM."))));
    try testing.expect(!cache_encode.name_equal(&rig.chunks, first, entry_bytes, &(try Name.parse("www.example.co."))));
    try testing.expect(!cache_encode.name_equal(&rig.chunks, first, entry_bytes, &(try Name.parse("www.example.con."))));
}

test "a name longer than its whole entry is not the key, and the compare reads nothing past it" {
    var rig: Rig = .{};
    // A negative holds its key alone: four octets for `a.`. Two distinct names in wire form differ
    // inside the shorter one, so only a name past the entry's end needs the length to refuse it.
    const short = try Name.parse("a.");
    var pool = cache_chunks.Pool.init(&rig.chunks);
    const entry: Entry = .{ .name = &short, .kind = .a, .answers = null, .ttl_seconds = ttl_seconds, .chain = null };
    const entry_bytes = cache_encode.bytes_of(&entry);
    try testing.expectEqual(@as(usize, 1 + short.len), entry_bytes);
    var writer = cache_chunks.Writer.init(&pool, entry_bytes);
    cache_encode.write(&writer, &entry, .write);
    const first = writer.finish();
    const longer = try Name.parse("ab.");
    try testing.expect(longer.len > entry_bytes - 1);
    try testing.expect(!cache_encode.name_equal(&rig.chunks, first, entry_bytes, &longer));
    try testing.expect(cache_encode.name_equal(&rig.chunks, first, entry_bytes, &short));
}
