//! The tests of the space a put makes in the pool (docs/design.md §16 decision 69): the hand runs
//! until a put has its chunks, a put in place keeps its place, and a freed chunk serves before a
//! fresh one. `cache_sweep.zig` drives the hand over entries of one chunk each.
const std = @import("std");
const testing = std.testing;
const wire = @import("wire");
const cache = @import("cache.zig");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const cache_chunks = @import("cache_chunks.zig");
const cache_encode = @import("cache_encode.zig");
const cache_storage = @import("cache_storage.zig");
const cache_entry = @import("cache_entry.zig");
const cache_slot = @import("cache_slot.zig");
const fixtures = @import("fixtures.zig");
const core = @import("core");
const ask = fixtures.question;

const ttl_seconds: u32 = 300;
const txt_code: u16 = 16;

/// A TXT answer for `text` whose entry takes `chunks` chunks to the octet.
fn answers_of_chunks(text: []const u8, chunks: usize) wire.Answers {
    return answers_of_octets(text, chunks * constants.chunk_data_bytes, 'x');
}

/// A TXT answer for `text` whose entry takes `entry_bytes` octets, its data all `fill`.
fn answers_of_octets(text: []const u8, entry_bytes: usize, fill: u8) wire.Answers {
    var answers = wire.Answers.init(.txt);
    answers.items.records.refs[0] = .{ .kind_code = txt_code, .ttl_seconds = ttl_seconds, .offset = 0, .len = 0 };
    answers.items.records.used = 0;
    answers.count = 1;
    answers.ttl_seconds = ttl_seconds;
    const question = ask(text);
    const empty: cache_encode.Entry = .{ .name = &question.name, .kind = .txt, .answers = &answers, .ttl_seconds = ttl_seconds, .chain = null };
    const used = entry_bytes - cache_encode.bytes_of(&empty);
    @memset(answers.items.records.bytes[0..used], fill);
    answers.items.records.refs[0].len = @intCast(used);
    answers.items.records.used = @intCast(used);
    // The entry points at the answers, so it measures the data just written.
    std.debug.assert(cache_encode.bytes_of(&empty) == entry_bytes);
    return answers;
}

fn put_txt(table: *cache.Cache, text: []const u8, chunks: usize) void {
    put_txt_octets(table, text, chunks * constants.chunk_data_bytes, 'x');
}

fn put_txt_octets(table: *cache.Cache, text: []const u8, entry_bytes: usize, fill: u8) void {
    const answers = answers_of_octets(text, entry_bytes, fill);
    table.put(&txt(text), &answers, null, .unchecked, 0);
}

fn txt(text: []const u8) core.Question {
    var question = ask(text);
    question.kind = .txt;
    return question;
}

/// The slot that holds the TXT entry of `text`.
fn slot_of(table: *cache.Cache, text: []const u8) *cache_slot.Slot {
    const question = txt(text);
    return &table.slots[cache_entry.find(table, &question, cache_entry.hash_of(table, &question)).?];
}

/// Whether the TXT entry of `text` holds `entry_bytes` octets, its record data all `fill`, under
/// its key folded.
fn holds_octets(table: *cache.Cache, text: []const u8, entry_bytes: usize, fill: u8) !void {
    const hit = table.get(&txt(text), 0).?;
    const put = answers_of_octets(text, entry_bytes, fill);
    const records = hit.answers.records();
    try testing.expectEqual(put.items.records.used, records.used);
    for (records.bytes[0..records.used]) |octet| try testing.expectEqual(fill, octet);
    var folded = ask(text).name;
    folded.fold_case();
    try testing.expectEqualSlices(u8, folded.wire(), hit.name.wire());
    try testing.expectEqual(@as(u16, @intCast(entry_bytes)), slot_of(table, text).entry_bytes);
}

fn holds(table: *cache.Cache, text: []const u8) bool {
    return table.get(&txt(text), 0) != null;
}

test "a put runs the hand until it has its chunks, past slots that are free" {
    // 20 answers take the 83 chunks of the longest entry, and six entries here fill them.
    var fixture: fixtures.Fixture(20) = .{};
    var table = fixture.init();
    try testing.expectEqual(@as(usize, 83), table.pool.chunks.len);
    for ([_][]const u8{ "a.example", "b.example", "c.example" }) |text| put_txt(&table, text, 1);
    put_txt(&table, "big1.example", 30);
    put_txt(&table, "big2.example", 30);
    put_txt(&table, "big3.example", 20);
    try testing.expectEqual(@as(u32, 0), table.pool.free_count);
    // Fourteen slots are free and no chunk is: the oldest unvisited entry goes, a of one chunk.
    put_txt(&table, "d.example", 1);
    try testing.expect(!holds(&table, "a.example"));
    try testing.expectEqual(@as(usize, 6), table.len());
    try testing.expect(holds(&table, "b.example"));
    // Thirty chunks: the hand passes b, visited, and evicts c and then big1, one put, two entries.
    put_txt(&table, "big4.example", 30);
    for ([_][]const u8{ "c.example", "big1.example" }) |text| try testing.expect(!holds(&table, text));
    for ([_][]const u8{ "b.example", "big2.example", "big3.example", "d.example", "big4.example" }) |text| {
        try testing.expect(holds(&table, text));
    }
    try testing.expectEqual(@as(usize, 5), table.len());
}

test "a put in place that grows evicts another entry and keeps its own place and bit" {
    var fixture: fixtures.Fixture(20) = .{};
    var table = fixture.init();
    put_txt(&table, "a.example", 1);
    put_txt(&table, "big1.example", 30);
    put_txt(&table, "big2.example", 30);
    put_txt(&table, "big3.example", 21);
    try testing.expectEqual(@as(u32, 1), table.pool.free_count);
    const kept = table.order.oldest;
    // a grows to three chunks: its own chunk goes back, and the hand passes over a, the oldest,
    // to evict big1.
    put_txt(&table, "a.example", 3);
    try testing.expectEqual(kept, table.order.oldest);
    try testing.expect(table.slots[kept].visited);
    try testing.expect(!holds(&table, "big1.example"));
    try testing.expect(holds(&table, "big2.example"));
    var question = ask("a.example");
    question.kind = .txt;
    const hit = table.get(&question, 0).?;
    const grown = answers_of_chunks("a.example", 3);
    try testing.expectEqual(grown.items.records.used, hit.answers.records().used);
    try testing.expectEqual(@as(usize, 3), table.len());
    try testing.expectEqual(@as(u32, 83 - 3 - 30 - 21), table.pool.free_count);
}

test "a put in place of as many chunks writes over them, and leaves the key and the pool as they were" {
    var fixture: fixtures.Fixture(20) = .{};
    var table = fixture.init();
    put_txt(&table, "a.example", 2);
    // b grows and then shrinks, so two chunks are on the list of freed chunks.
    put_txt(&table, "b.example", 1);
    put_txt(&table, "b.example", 3);
    put_txt(&table, "b.example", 1);
    const first = slot_of(&table, "a.example").first;
    const second_chunk = table.pool.chunks[first].next;
    const pool = table.pool;
    try testing.expect(pool.freed != cache_chunks.none);
    // Seven octets fewer, still two chunks, the question in capitals: the key stays as it was.
    put_txt_octets(&table, "A.EXAMPLE", 2 * constants.chunk_data_bytes - 7, 'y');
    try testing.expectEqual(first, slot_of(&table, "a.example").first);
    try testing.expectEqual(second_chunk, table.pool.chunks[first].next);
    try testing.expectEqual(pool.free_count, table.pool.free_count);
    try testing.expectEqual(pool.fresh, table.pool.fresh);
    try testing.expectEqual(pool.freed, table.pool.freed);
    try holds_octets(&table, "a.example", 2 * constants.chunk_data_bytes - 7, 'y');
    try holds_octets(&table, "b.example", constants.chunk_data_bytes, 'x');
}

test "a put in place of fewer chunks gives its own back, and takes the first of them again" {
    var fixture: fixtures.Fixture(20) = .{};
    var table = fixture.init();
    put_txt(&table, "a.example", 3);
    put_txt(&table, "b.example", 1);
    const first = slot_of(&table, "a.example").first;
    const second_chunk = table.pool.chunks[first].next;
    const free_count = table.pool.free_count;
    put_txt_octets(&table, "a.example", constants.chunk_data_bytes, 'y');
    try testing.expectEqual(first, slot_of(&table, "a.example").first);
    try testing.expectEqual(second_chunk, table.pool.freed);
    try testing.expectEqual(free_count + 2, table.pool.free_count);
    try holds_octets(&table, "a.example", constants.chunk_data_bytes, 'y');
    try holds_octets(&table, "b.example", constants.chunk_data_bytes, 'x');
}

test "a put in place over a key that ends past the first chunk writes after the key" {
    var fixture: fixtures.Fixture(20) = .{};
    var table = fixture.init();
    // A key of 72 octets: its length and the first 59 fill the first chunk.
    const text = "aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc.example";
    try testing.expectEqual(@as(usize, 72), ask(text).name.len);
    put_txt(&table, text, 3);
    const free_count = table.pool.free_count;
    put_txt_octets(&table, text, 3 * constants.chunk_data_bytes - 1, 'y');
    try testing.expectEqual(free_count, table.pool.free_count);
    try holds_octets(&table, text, 3 * constants.chunk_data_bytes - 1, 'y');
}

test "a cache that turns over its names reuses freed chunks and writes no fresh one" {
    var fixture: fixtures.Fixture(8) = .{};
    var table = fixture.init();
    const answers = fixtures.answers_v4(1, ttl_seconds);
    var name: [16]u8 = undefined;
    for (0..32) |index| {
        const text = std.fmt.bufPrint(&name, "n{d}.example", .{index}) catch unreachable;
        table.put(&ask(text), &answers, null, .unchecked, 0);
        // Eight answers of one chunk each: the first eight take fresh chunks, and every later put
        // takes the chunk its eviction freed.
        try testing.expectEqual(@as(u32, @intCast(@min(index + 1, 8))), table.pool.fresh);
    }
    try testing.expectEqual(@as(usize, 8), table.len());
    table.flush();
    try testing.expectEqual(@as(u32, 0), table.pool.fresh);
    try testing.expectEqual(@as(u32, @intCast(table.pool.chunks.len)), table.pool.free_count);
}

test "a cache over the octets of n answers keeps n headers, at each alignment of its buffer" {
    const entries = 5;
    var memory: [cache.Cache.bytes_for(entries) + constants.memory_alignment]u8 align(constants.memory_alignment) = undefined;
    for (0..constants.memory_alignment) |offset| {
        var table = cache.Cache.init(memory[offset..][0..cache.Cache.bytes_for(entries)], fixtures.seed, constants.ttl_seconds_max_default);
        try testing.expectEqual(@as(usize, entries), table.slots.len);
        try testing.expectEqual(cache_storage.chunks_for(entries), table.pool.chunks.len);
        const answers = fixtures.answers_v4(1, ttl_seconds);
        table.put(&ask("a.example"), &answers, null, .unchecked, 0);
        try testing.expectEqualSlices(u8, ask("a.example").name.wire(), table.get(&ask("a.example"), 0).?.name.wire());
    }
}

test "a cache of one answer gives a put the whole pool" {
    var fixture: fixtures.Fixture(1) = .{};
    var table = fixture.init();
    try testing.expectEqual(limits.chunks_per_entry_max, table.pool.chunks.len);
    put_txt(&table, "a.example", 30);
    put_txt(&table, "b.example", 30);
    try testing.expect(!holds(&table, "a.example"));
    try testing.expect(holds(&table, "b.example"));
    try testing.expectEqual(@as(u32, @intCast(limits.chunks_per_entry_max - 30)), table.pool.free_count);
}
