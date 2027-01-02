//! An `AddressLookup` on the engine, on the twin (docs/design.md §16 decision 72): the two
//! families joined, the search list in a full table, a result of another lookup, a cancel, and a
//! `deinit` in the middle of a walk.
const std = @import("std");
const testing = std.testing;
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const io = @import("io.zig");

const fixtures = @import("fixtures.zig");
const sim_test = @import("io_sim_test.zig");
const question = sim_test.question;

/// An engine whose table holds one pair of lookups and no more.
const Rig = sim_test.RigOf(io.Resolver(.{ .lookups = fixtures.pair_lookups, .group_buffers = fixtures.group_buffers }));
const answering: [fixtures.servers]rotor.server.Script = @splat(.{});
/// Each server says that no name exists.
const nothing: [fixtures.servers]rotor.server.Script = @splat(.{ .nxdomain_per_256 = fixtures.always });
const silent: [fixtures.servers]rotor.server.Script = @splat(.{ .down = true });
const two_suffixes = [_]cocuyo.Name{ cocuyo.Name.parse("a.example.") catch unreachable, cocuyo.Name.parse("b.example.") catch unreachable };

/// Takes results until `lookup` has ended. Each result must be one of its own. How many it took.
fn finish(rig: *Rig, lookup: *cocuyo.AddressLookup) !usize {
    var taken: usize = 0;
    while (lookup.outcome() == null) : (taken += 1) {
        const result = try rig.until_result();
        try testing.expect(rig.engine.advance_addresses(lookup, &result, rig.loop.now()));
    }
    try testing.expectEqual(0, rig.engine.in_flight());
    try testing.expectEqual(null, rig.engine.take(rig.loop.now()));
    return taken;
}

fn expect_failed(lookup: *const cocuyo.AddressLookup, err: cocuyo.Error) !void {
    try testing.expectEqual(err, lookup.outcome().?.failed.err);
}

test "decision 72: the engine answers a host with both families, and then from the cache" {
    var rig: Rig = .{};
    try rig.init(201, answering, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "example.com", null, .{}, rig.loop.now());
    try testing.expectEqual(2, try finish(&rig, &lookup));
    const info = lookup.outcome().?.answered;
    try testing.expectEqual(2, info.addresses.len);
    // RFC 6724 §6 puts the IPv6 address first.
    try testing.expectEqual(cocuyo.Family.ipv6, info.addresses[0].family);
    try testing.expectEqual(cocuyo.Family.ipv4, info.addresses[1].family);
    try testing.expectEqual(null, info.partial);
    // The second walk finds both answers in the cache, so it needs no tick.
    try rig.engine.start_addresses(&lookup, null, "example.com", null, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = rig.engine.take(rig.loop.now()).?;
        try testing.expect(rig.engine.advance_addresses(&lookup, &result, rig.loop.now()));
    }
    try testing.expect(lookup.outcome().? == .answered);
    try rig.deinit();
}

test "decision 72: over TCP, one family's result leaves the other on its connection" {
    var rig: Rig = .{};
    // With this seed, the two answers on the one connection come in two events.
    try rig.init(213, answering, .{ .servers = &.{}, .search = &.{}, .use_tcp = true });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "example.com", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    const other = 1 - first.handle.index;
    try testing.expect(rig.engine.tcp_connection[other] != null);
    try testing.expect(rig.engine.advance_addresses(&lookup, &first, rig.loop.now()));
    try testing.expect(rig.engine.tcp_connection[other] != null);
    try testing.expectEqual(1, try finish(&rig, &lookup));
    try testing.expectEqual(2, lookup.outcome().?.answered.addresses.len);
    try rig.deinit();
}

test "decision 72: a walk asks about each candidate of the search list, in a table with space for one pair" {
    var rig: Rig = .{};
    try rig.init(202, nothing, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "host", null, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = try rig.until_result();
        try testing.expect(rig.engine.advance_addresses(&lookup, &result, rig.loop.now()));
    }
    // The questions about the next candidate go out now, and not at the next event of the loop.
    try testing.expectEqual([_]bool{ true, true }, rig.engine.send_in_flight);
    // `host.a.example.`, `host.b.example.` and `host.`, each with its two families.
    try testing.expectEqual(3 * 2, 2 + try finish(&rig, &lookup));
    try expect_failed(&lookup, cocuyo.Error.NameNotFound);
    try rig.deinit();
}

test "decision 72: a name that needs no question has its outcome at once, and bad names are refused" {
    var rig: Rig = .{};
    try rig.init(203, silent, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "192.0.2.7", null, .{}, rig.loop.now());
    try testing.expectEqual(1, lookup.outcome().?.answered.addresses.len);
    var storage: cocuyo.hosts.Storage = undefined;
    const hosts = cocuyo.hosts.parse("192.0.2.8 box.example\n", &storage);
    try rig.engine.start_addresses(&lookup, &hosts, "box.example.", null, .{}, rig.loop.now());
    try testing.expectEqual(1, lookup.outcome().?.answered.addresses.len);
    const long_label: [cocuyo.limits.name_text_bytes_max]u8 = @splat('a');
    try testing.expectError(cocuyo.Error.LabelTooLong, rig.engine.start_addresses(&lookup, null, &long_label, null, .{}, rig.loop.now()));
    try testing.expectEqual(0, rig.engine.in_flight());
    try rig.deinit();
}

test "decision 72: a walk refuses the result of another lookup, and take frees that one" {
    var rig: Rig = .{};
    try rig.init(204, answering, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    const other = try rig.engine.start(&question("other.example."), rig.loop.now());
    // One slot is free, and a pair needs two. The walk that did not start leaves none behind.
    try testing.expectError(error.NoSlot, rig.engine.start_addresses(&lookup, null, "example.com", null, .{}, rig.loop.now()));
    try testing.expectEqual(1, rig.engine.in_flight());
    try rig.engine.start_addresses(&lookup, null, "example.com", .ipv4, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = try rig.until_result();
        const taken = rig.engine.advance_addresses(&lookup, &result, rig.loop.now());
        try testing.expectEqual(result.handle != other, taken);
        // The refused result is still valid here.
        if (!taken) try testing.expectEqual(1, result.outcome.answer.addresses.len);
    }
    try testing.expectEqual(null, rig.engine.take(rig.loop.now()));
    try testing.expectEqual(0, rig.engine.in_flight());
    try testing.expect(lookup.outcome().? == .answered);
    try rig.deinit();
}

test "decision 72: a cancelled walk ends with Canceled, and its results are ready at once" {
    var rig: Rig = .{};
    try rig.init(205, silent, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "host", null, .{}, rig.loop.now());
    rig.engine.cancel_addresses(&lookup, rig.loop.now());
    for (0..2) |_| {
        const result = rig.engine.take(rig.loop.now()).?;
        try testing.expect(rig.engine.advance_addresses(&lookup, &result, rig.loop.now()));
    }
    try expect_failed(&lookup, cocuyo.Error.Canceled);
    try rig.deinit();
}

test "decision 72: after deinit, a walk ends with Canceled and asks about no other candidate" {
    var rig: Rig = .{};
    try rig.init(206, nothing, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "host", null, .{}, rig.loop.now());
    // The first family's `NameNotFound` is taken, and it cancels the other family.
    const first = try rig.until_result();
    try testing.expectEqual(cocuyo.Error.NameNotFound, first.outcome.failure.err);
    rig.engine.deinit();
    try testing.expect(rig.engine.advance_addresses(&lookup, &first, rig.loop.now()));
    _ = try finish(&rig, &lookup);
    try expect_failed(&lookup, cocuyo.Error.Canceled);
    for (0..fixtures.until_rounds_max) |_| {
        if (rig.engine.stopped()) break;
        _ = try rig.step(fixtures.wait_ns);
    }
    rig.engine.close();
    rig.loop.deinit();
}

test "decision 72: a lookup starts in a slot whose handle came again" {
    var rig: Rig = .{};
    try rig.init(207, answering, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "example.com", null, .{}, rig.loop.now());
    _ = try finish(&rig, &lookup);
    _ = try rig.engine.start(&question("other.example."), rig.loop.now());
    // Each refused start takes the free slot and gives it back. After the last one, the slot's
    // handle is the one that it had for the first lookup.
    for (0..std.math.maxInt(u16)) |_| {
        try testing.expectError(error.NoSlot, rig.engine.start_addresses(&lookup, null, "example.com", null, .{}, rig.loop.now()));
    }
    try rig.engine.start_addresses(&lookup, null, "example.com", .ipv4, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = try rig.until_result();
        _ = rig.engine.advance_addresses(&lookup, &result, rig.loop.now());
    }
    try testing.expect(lookup.outcome().? == .answered);
    _ = rig.engine.take(rig.loop.now());
    try rig.deinit();
}

test "decision 72: the next candidate starts in a slot whose handle came again" {
    var rig: Rig = .{};
    try rig.init(208, nothing, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "host", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    try testing.expect(rig.engine.advance_addresses(&lookup, &first, rig.loop.now()));
    const second = try rig.until_result();
    // What the engine would hold for the two slots, had it reported these handles before.
    for (&rig.engine.handles, &rig.engine.reported) |*handle, *reported| {
        handle.generation +%= 1;
        reported.* = true;
    }
    try testing.expect(rig.engine.advance_addresses(&lookup, &second, rig.loop.now()));
    _ = try finish(&rig, &lookup);
    try expect_failed(&lookup, cocuyo.Error.NameNotFound);
    try rig.deinit();
}

test "decision 72: cancel_all leaves the walk its next candidate, and cancel_addresses leaves it none" {
    var rig: Rig = .{};
    try rig.init(209, nothing, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_addresses(&lookup, null, "host", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    rig.engine.cancel_all(rig.loop.now());
    try testing.expect(rig.engine.advance_addresses(&lookup, &first, rig.loop.now()));
    const second = rig.engine.take(rig.loop.now()).?;
    try testing.expect(rig.engine.advance_addresses(&lookup, &second, rig.loop.now()));
    try testing.expectEqual(2, lookup.in_flight());
    // The steps that docs/usage.md gives before a `reinit`.
    rig.engine.cancel_addresses(&lookup, rig.loop.now());
    for (0..2) |_| {
        const result = rig.engine.take(rig.loop.now()).?;
        try testing.expect(rig.engine.advance_addresses(&lookup, &result, rig.loop.now()));
    }
    try testing.expectEqual(null, rig.engine.take(rig.loop.now()));
    try expect_failed(&lookup, cocuyo.Error.Canceled);
    try rig.engine.reinit(&rig.config, &rig.cache_memory, 210, rig.loop.now());
    try rig.deinit();
}
