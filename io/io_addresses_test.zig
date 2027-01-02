//! Tests of the engine's address lookups, run on the twin (docs/design.md §16 decision 72).
const std = @import("std");
const testing = std.testing;
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const io = @import("io.zig");

const constants = @import("constants.zig");
const fixtures = @import("fixtures.zig");
const sim_test = @import("io_sim_test.zig");
const question = sim_test.question;

/// An engine with slots for one address lookup.
const Rig = sim_test.RigOf(io.Resolver(.{ .lookups = constants.address_lookup_slots, .group_buffers = fixtures.group_buffers }));
const answering: [fixtures.servers]rotor.server.Script = @splat(.{});
/// Each server answers NXDOMAIN.
const nxdomain: [fixtures.servers]rotor.server.Script = @splat(.{ .nxdomain_per_256 = fixtures.always });
const silent: [fixtures.servers]rotor.server.Script = @splat(.{ .down = true });
const two_suffixes = [_]cocuyo.Name{ cocuyo.Name.parse("a.example.") catch unreachable, cocuyo.Name.parse("b.example.") catch unreachable };

/// Processes results until `lookup` has an outcome, and returns their number. Each must belong to `lookup`.
fn finish(rig: *Rig, lookup: *cocuyo.AddressLookup) !usize {
    var taken: usize = 0;
    while (lookup.outcome() == null) : (taken += 1) {
        const result = try rig.until_result();
        try testing.expect(rig.engine.process_address_result(lookup, &result, rig.loop.now()));
    }
    try testing.expectEqual(0, rig.engine.in_flight());
    try testing.expectEqual(null, rig.engine.take(rig.loop.now()));
    return taken;
}

fn expect_failed(lookup: *const cocuyo.AddressLookup, err: cocuyo.Error) !void {
    try testing.expectEqual(err, lookup.outcome().?.failed.err);
}

test "decision 72: an address lookup returns IPv6 and IPv4 addresses, and uses the cache" {
    var rig: Rig = .{};
    try rig.init(201, answering, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "example.com", null, .{}, rig.loop.now());
    try testing.expectEqual(2, try finish(&rig, &lookup));
    const info = lookup.outcome().?.answered;
    try testing.expectEqual(2, info.addresses.len);
    // RFC 6724 §6 puts the IPv6 address first.
    try testing.expectEqual(cocuyo.Family.ipv6, info.addresses[0].family);
    try testing.expectEqual(cocuyo.Family.ipv4, info.addresses[1].family);
    try testing.expectEqual(null, info.partial);
    // Both answers are in the cache, so the second lookup needs no tick.
    try rig.engine.start_address_lookup(&lookup, null, "example.com", null, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = rig.engine.take(rig.loop.now()).?;
        try testing.expect(rig.engine.process_address_result(&lookup, &result, rig.loop.now()));
    }
    try testing.expect(lookup.outcome().? == .answered);
    try rig.deinit();
}

test "decision 72: over TCP, the first result does not disturb the query that is still in flight" {
    var rig: Rig = .{};
    // With this seed, the two answers arrive in separate events.
    try rig.init(213, answering, .{ .servers = &.{}, .search = &.{}, .use_tcp = true });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "example.com", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    const other = 1 - first.handle.index;
    try testing.expect(rig.engine.tcp_connection[other] != null);
    try testing.expect(rig.engine.process_address_result(&lookup, &first, rig.loop.now()));
    try testing.expect(rig.engine.tcp_connection[other] != null);
    try testing.expectEqual(1, try finish(&rig, &lookup));
    try testing.expectEqual(2, lookup.outcome().?.answered.addresses.len);
    try rig.deinit();
}

test "decision 72: an address lookup tries each name of the search list with two slots" {
    var rig: Rig = .{};
    try rig.init(202, nxdomain, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "host", null, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = try rig.until_result();
        try testing.expect(rig.engine.process_address_result(&lookup, &result, rig.loop.now()));
    }
    // `process_address_result` has already sent the next queries, before any other event.
    try testing.expectEqual([_]bool{ true, true }, rig.engine.send_in_flight);
    // A and AAAA for each of `host.a.example.`, `host.b.example.` and `host.`.
    try testing.expectEqual(3 * 2, 2 + try finish(&rig, &lookup));
    try expect_failed(&lookup, cocuyo.Error.NameNotFound);
    try rig.deinit();
}

test "decision 72: a numeric name and a name in the hosts table need no query, and an invalid name is an error" {
    var rig: Rig = .{};
    try rig.init(203, silent, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "192.0.2.7", null, .{}, rig.loop.now());
    try testing.expectEqual(1, lookup.outcome().?.answered.addresses.len);
    var storage: cocuyo.hosts.Storage = undefined;
    const hosts = cocuyo.hosts.parse("192.0.2.8 box.example\n", &storage);
    try rig.engine.start_address_lookup(&lookup, &hosts, "box.example.", null, .{}, rig.loop.now());
    try testing.expectEqual(1, lookup.outcome().?.answered.addresses.len);
    const long_label: [cocuyo.limits.name_text_bytes_max]u8 = @splat('a');
    try testing.expectError(cocuyo.Error.LabelTooLong, rig.engine.start_address_lookup(&lookup, null, &long_label, null, .{}, rig.loop.now()));
    try testing.expectEqual(0, rig.engine.in_flight());
    try rig.deinit();
}

test "decision 72: process_address_result returns false for the result of another lookup" {
    var rig: Rig = .{};
    try rig.init(204, answering, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    const other = try rig.engine.start(&question("other.example."), rig.loop.now());
    // Only one slot is free. The failed start must not keep it.
    try testing.expectError(error.NoSlot, rig.engine.start_address_lookup(&lookup, null, "example.com", null, .{}, rig.loop.now()));
    try testing.expectEqual(1, rig.engine.in_flight());
    try rig.engine.start_address_lookup(&lookup, null, "example.com", .ipv4, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = try rig.until_result();
        const taken = rig.engine.process_address_result(&lookup, &result, rig.loop.now());
        try testing.expectEqual(result.handle != other, taken);
        // This result is still valid.
        if (!taken) try testing.expectEqual(1, result.outcome.answer.addresses.len);
    }
    try testing.expectEqual(null, rig.engine.take(rig.loop.now()));
    try testing.expectEqual(0, rig.engine.in_flight());
    try testing.expect(lookup.outcome().? == .answered);
    try rig.deinit();
}

test "decision 72: a cancelled address lookup fails with Canceled, without a tick" {
    var rig: Rig = .{};
    try rig.init(205, silent, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "host", null, .{}, rig.loop.now());
    rig.engine.cancel_address_lookup(&lookup, rig.loop.now());
    for (0..2) |_| {
        const result = rig.engine.take(rig.loop.now()).?;
        try testing.expect(rig.engine.process_address_result(&lookup, &result, rig.loop.now()));
    }
    try expect_failed(&lookup, cocuyo.Error.Canceled);
    try rig.deinit();
}

test "decision 72: after deinit, an address lookup fails with Canceled and sends no query" {
    var rig: Rig = .{};
    try rig.init(206, nxdomain, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "host", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    try testing.expectEqual(cocuyo.Error.NameNotFound, first.outcome.failure.err);
    rig.engine.deinit();
    try testing.expect(rig.engine.process_address_result(&lookup, &first, rig.loop.now()));
    _ = try finish(&rig, &lookup);
    try expect_failed(&lookup, cocuyo.Error.Canceled);
    for (0..fixtures.until_rounds_max) |_| {
        if (rig.engine.stopped()) break;
        _ = try rig.step(fixtures.wait_ns);
    }
    rig.engine.close();
    rig.loop.deinit();
}

test "decision 72: an address lookup can start in a slot with a repeated handle" {
    var rig: Rig = .{};
    try rig.init(207, answering, .{ .servers = &.{}, .search = &.{} });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "example.com", null, .{}, rig.loop.now());
    _ = try finish(&rig, &lookup);
    _ = try rig.engine.start(&question("other.example."), rig.loop.now());
    // Each failed start increments the 16-bit generation of the free slot. After the last one, the
    // handle is the same as in the first lookup.
    for (0..std.math.maxInt(u16)) |_| {
        try testing.expectError(error.NoSlot, rig.engine.start_address_lookup(&lookup, null, "example.com", null, .{}, rig.loop.now()));
    }
    try rig.engine.start_address_lookup(&lookup, null, "example.com", .ipv4, .{}, rig.loop.now());
    for (0..2) |_| {
        const result = try rig.until_result();
        _ = rig.engine.process_address_result(&lookup, &result, rig.loop.now());
    }
    try testing.expect(lookup.outcome().? == .answered);
    _ = rig.engine.take(rig.loop.now());
    try rig.deinit();
}

test "decision 72: the next name of the search list can start in slots with repeated handles" {
    var rig: Rig = .{};
    try rig.init(208, nxdomain, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "host", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    try testing.expect(rig.engine.process_address_result(&lookup, &first, rig.loop.now()));
    const second = try rig.until_result();
    // Set the state that the engine has after the generations of both slots wrapped.
    for (&rig.engine.handles, &rig.engine.reported) |*handle, *reported| {
        handle.generation +%= 1;
        reported.* = true;
    }
    try testing.expect(rig.engine.process_address_result(&lookup, &second, rig.loop.now()));
    _ = try finish(&rig, &lookup);
    try expect_failed(&lookup, cocuyo.Error.NameNotFound);
    try rig.deinit();
}

test "decision 72: after cancel_all an address lookup can continue, and after cancel_address_lookup it cannot" {
    var rig: Rig = .{};
    try rig.init(209, nxdomain, .{ .servers = &.{}, .search = &two_suffixes });
    var lookup: cocuyo.AddressLookup = undefined;
    try rig.engine.start_address_lookup(&lookup, null, "host", null, .{}, rig.loop.now());
    const first = try rig.until_result();
    rig.engine.cancel_all(rig.loop.now());
    try testing.expect(rig.engine.process_address_result(&lookup, &first, rig.loop.now()));
    const second = rig.engine.take(rig.loop.now()).?;
    try testing.expect(rig.engine.process_address_result(&lookup, &second, rig.loop.now()));
    try testing.expectEqual(2, lookup.in_flight());
    // The steps before a `reinit` in docs/usage.md.
    rig.engine.cancel_address_lookup(&lookup, rig.loop.now());
    for (0..2) |_| {
        const result = rig.engine.take(rig.loop.now()).?;
        try testing.expect(rig.engine.process_address_result(&lookup, &result, rig.loop.now()));
    }
    try testing.expectEqual(null, rig.engine.take(rig.loop.now()));
    try expect_failed(&lookup, cocuyo.Error.Canceled);
    try rig.engine.reinit(&rig.config, &rig.cache_memory, 210, rig.loop.now());
    try rig.deinit();
}
