//! The floor of the rivals' comparison (bench/rivals/README.md): each lookup is one query sent on
//! one socket and its reply read back, with no resolver between them. It runs the schedule each
//! resolver runs, on one thread, so its numbers are what the kernel, the responder and the machine
//! cost alone. A query id is the slot the lookup holds, so a reply finds its lookup in one read.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const wire = @import("wire");
const harness = @import("../harness.zig");
const constants = @import("constants.zig");
const schedule_module = @import("schedule.zig");
const kernel = @import("kernel.zig");
const udp = @import("udp.zig");
const responder_module = @import("responder.zig");
const Schedule = schedule_module.Schedule;
const Outcome = schedule_module.Outcome;
const Record = schedule_module.Record;
const c = std.c;

const header_bytes = cocuyo.constants.header_bytes;
/// The mark of a slot that holds no lookup.
const slot_free = std.math.maxInt(u32);

/// One row: the socket, the schedule, and which lookup each slot holds.
const Row = struct {
    socket: udp.Socket,
    schedule: Schedule,
    begin_ns: u64,
    total: u32,
    record: Record,
    lookup_of: [constants.in_flight_max]u32 = @splat(slot_free),
    free: [constants.in_flight_max]u16 = undefined,
    free_count: u32 = 0,
    next: u32 = 0,
    done: u32 = 0,
    failures: u32 = 0,
    /// When a reply last came, or the row began: a row that learns nothing for
    /// `floor_wait_ns_max` counts every lookup out as failed.
    last_received_ns: u64 = 0,

    fn due_ns(self: *const Row, index: u32) u64 {
        return self.schedule.due_ns(self.begin_ns, index);
    }
};

/// Runs `total` lookups against the responder at `port`, each sent when `schedule` says it is due,
/// and writes each one's latency and lateness into `record`.
pub fn run(port: u16, schedule: Schedule, total: u32, record: Record) !Outcome {
    assert(schedule.in_flight >= 1 and schedule.in_flight <= constants.in_flight_max);
    assert(record.holds(total));
    const socket = try udp.open(0);
    defer udp.close(socket);
    const server = udp.loopback(port);
    if (c.connect(socket, @ptrCast(&server), @sizeOf(udp.Address)) != 0) return error.ConnectFailed;
    const kernel_before = kernel.read();
    var row: Row = .{ .socket = socket, .schedule = schedule, .begin_ns = harness.now_ns(), .total = total, .record = record };
    row.last_received_ns = row.begin_ns;
    for (0..schedule.in_flight) |slot| row.free[slot] = @intCast(schedule.in_flight - 1 - slot);
    row.free_count = schedule.in_flight;
    // Each pass sends a lookup, settles a reply or fails what the responder never answered.
    while (row.done < total) {
        try send_due(&row);
        wait(&row);
        receive_all(&row);
        expire(&row);
    }
    return .{
        .elapsed_ns = harness.now_ns() - row.begin_ns,
        .failures = row.failures,
        .in_flight_peak = schedule.in_flight,
        .hits = 0,
        .kernel = kernel.since(kernel_before, kernel.read()),
    };
}

/// Sends each lookup that is due while a slot is free.
fn send_due(row: *Row) !void {
    var query: [constants.floor_query_bytes_max]u8 = undefined;
    while (row.next < row.total and row.free_count > 0) {
        const now = harness.now_ns();
        const due = row.due_ns(row.next);
        if (due > now) return;
        row.free_count -= 1;
        const slot = row.free[row.free_count];
        assert(row.lookup_of[slot] == slot_free);
        row.lookup_of[slot] = row.next;
        row.record.late[row.next] = now - due;
        const len = write_query(&query, slot, row.next);
        if (c.send(row.socket, &query, len, 0) != @as(isize, @intCast(len))) return error.SendFailed;
        row.next += 1;
    }
}

/// Waits until a reply comes or the next lookup is due, whichever is first.
fn wait(row: *const Row) void {
    var wait_ns: u64 = constants.floor_wait_ns_max;
    if (row.next < row.total and row.free_count > 0) wait_ns = row.due_ns(row.next) -| harness.now_ns();
    if (wait_ns == 0) return;
    var fds = [_]c.pollfd{.{ .fd = row.socket, .events = c.POLL.IN, .revents = 0 }};
    if (builtin.os.tag == .linux) {
        const timeout: c.timespec = .{ .sec = @intCast(wait_ns / constants.ns_per_s), .nsec = @intCast(wait_ns % constants.ns_per_s) };
        _ = c.ppoll(&fds, fds.len, &timeout, null);
    } else {
        // poll counts whole milliseconds. Only Linux's numbers are published.
        _ = c.poll(&fds, fds.len, @intCast(std.math.divCeil(u64, wait_ns, constants.ns_per_ms) catch unreachable));
    }
}

/// Reads every reply waiting on the socket and settles its lookup.
fn receive_all(row: *Row) void {
    var reply: [constants.datagram_bytes_max]u8 = undefined;
    // At most one reply for each slot can be waiting, and a stray one costs one pass.
    for (0..constants.in_flight_max) |_| {
        const got = c.recv(row.socket, &reply, reply.len, c.MSG.DONTWAIT);
        if (got < 0) return;
        settle(row, reply[0..@intCast(got)]);
    }
}

/// Ends the lookup a reply's id names: its latency, and a failure unless the reply says NOERROR.
fn settle(row: *Row, reply: []const u8) void {
    const header = wire.header.parse(reply) catch return;
    if (header.id >= row.schedule.in_flight) return;
    const index = row.lookup_of[header.id];
    if (index == slot_free) return;
    const now = harness.now_ns();
    row.record.latencies[index] = now - row.due_ns(index);
    if (header.flags & wire.constants.rcode_mask != 0) row.failures += 1;
    release(row, header.id);
    row.last_received_ns = now;
}

/// Counts every lookup out as failed once the responder has said nothing for a while.
fn expire(row: *Row) void {
    const now = harness.now_ns();
    if (now - row.last_received_ns < constants.floor_wait_ns_max) return;
    for (0..row.schedule.in_flight) |slot| {
        const index = row.lookup_of[slot];
        if (index == slot_free) continue;
        row.record.latencies[index] = now - row.due_ns(index);
        row.failures += 1;
        release(row, @intCast(slot));
    }
    row.last_received_ns = now;
}

fn release(row: *Row, slot: u16) void {
    assert(row.lookup_of[slot] != slot_free);
    row.lookup_of[slot] = slot_free;
    row.free[row.free_count] = slot;
    row.free_count += 1;
    row.done += 1;
}

/// Writes the query of lookup `number` into `out` and returns its length: a header with `id` that
/// asks for recursion, and one question, `h<number>.example.` type A class IN, with no EDNS.
pub fn write_query(out: []u8, id: u16, number: u32) usize {
    assert(out.len >= constants.floor_query_bytes_max);
    const header: wire.header.Header = .{ .id = id, .flags = wire.constants.flag_recursion_desired, .qdcount = 1, .ancount = 0, .nscount = 0, .arcount = 0 };
    wire.header.write(&header, out);
    // The first label: its length, `h`, then the number's digits.
    out[header_bytes + 1] = 'h';
    const digits = std.fmt.bufPrint(out[header_bytes + 2 ..], "{d}", .{number}) catch unreachable;
    out[header_bytes] = @intCast(1 + digits.len);
    const at = header_bytes + 2 + digits.len;
    @memcpy(out[at..][0..constants.floor_question_tail.len], &constants.floor_question_tail);
    return at + constants.floor_question_tail.len;
}

test "the floor's query names h<number>.example. and asks for its A record" {
    var out: [constants.floor_query_bytes_max]u8 = undefined;
    const len = write_query(&out, 7, 1234);
    const header = try wire.header.parse(out[0..len]);
    try std.testing.expectEqual(@as(u16, 7), header.id);
    try std.testing.expectEqual(wire.constants.flag_recursion_desired, header.flags);
    try std.testing.expectEqual(@as(u16, 1), header.qdcount);
    try std.testing.expectEqualSlices(u8, "\x05h1234\x07example\x00\x00\x01\x00\x01", out[header_bytes..len]);
}

test "the longest name the floor asks fits its query buffer" {
    var out: [constants.floor_query_bytes_max]u8 = undefined;
    const len = write_query(&out, constants.in_flight_max - 1, std.math.maxInt(u32));
    try std.testing.expect(len <= out.len);
}

test "a reply settles the lookup its id names, and a reply that is not NOERROR fails it" {
    var latencies: [2]u64 = @splat(0);
    var late: [2]u64 = @splat(0);
    var row: Row = .{
        .socket = undefined,
        .schedule = .{ .period_ns = 0, .in_flight = 2 },
        .begin_ns = harness.now_ns(),
        .total = 2,
        .record = .{ .latencies = &latencies, .late = &late },
    };
    // Slot 0 holds lookup 1, and slot 1 holds lookup 0.
    row.lookup_of[0] = 1;
    row.lookup_of[1] = 0;
    var reply: [header_bytes]u8 = undefined;
    const server_failure = 2;
    wire.header.write(&.{ .id = 0, .flags = wire.constants.flag_response | server_failure, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 }, &reply);
    settle(&row, &reply);
    try std.testing.expectEqual(@as(u32, 1), row.failures);
    try std.testing.expectEqual(@as(u32, 1), row.done);
    try std.testing.expect(latencies[1] > 0 and latencies[0] == 0);
    try std.testing.expectEqual(slot_free, row.lookup_of[0]);
    // The slot is free again, so a second reply with its id settles nothing.
    settle(&row, &reply);
    try std.testing.expectEqual(@as(u32, 1), row.done);
    wire.header.write(&.{ .id = 1, .flags = wire.constants.flag_response, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 }, &reply);
    settle(&row, &reply);
    try std.testing.expectEqual(@as(u32, 1), row.failures);
    try std.testing.expectEqual(@as(u32, 2), row.done);
}

var test_latencies: [constants.test_total]u64 = undefined;
var test_late: [constants.test_total]u64 = undefined;

test "the floor sends each query when it is due, and the responder answers each one" {
    var responder: responder_module.Responder = .{ .socket = undefined, .port = 0 };
    try responder.start();
    defer responder.stop();
    const schedule: Schedule = .{ .period_ns = constants.test_period_ns, .in_flight = constants.test_in_flight };
    const outcome = try run(responder.port, schedule, constants.test_total, .{ .latencies = &test_latencies, .late = &test_late });
    try std.testing.expectEqual(@as(u32, 0), outcome.failures);
    try std.testing.expectEqual(@as(u64, constants.test_total), responder.answered());
    // No query goes out before it is due, and the loop waits past no due time.
    const last_due = schedule.due_ns(0, constants.test_total - 1);
    try std.testing.expect(outcome.elapsed_ns >= last_due);
    try std.testing.expect(outcome.elapsed_ns < last_due + constants.latency_ns_max);
    for (test_latencies) |latency| try std.testing.expect(latency > 0 and latency < constants.latency_ns_max);
}

test "the floor's latency counts the wait of a lookup that was due and had no space" {
    var responder: responder_module.Responder = .{ .socket = undefined, .port = 0 };
    try responder.start();
    defer responder.stop();
    const outcome = try run(responder.port, .{ .period_ns = 0, .in_flight = 1 }, constants.test_total, .{ .latencies = &test_latencies, .late = &test_late });
    try std.testing.expectEqual(@as(u32, 0), outcome.failures);
    // The last lookup was due when the row began, and went out once the others had ended.
    const last = constants.test_total - 1;
    try std.testing.expect(test_latencies[last] * 2 > outcome.elapsed_ns);
    try std.testing.expect(test_late[last] * 2 > outcome.elapsed_ns);
    try std.testing.expect(test_late[last] < test_latencies[last]);
}

test "the floor counts each lookup out as failed once the responder says nothing for a second" {
    // A socket that reads nothing is a responder that never answers.
    const silent = try udp.open(0);
    defer udp.close(silent);
    const total = constants.test_in_flight;
    const outcome = try run(udp.port_of(silent), .{ .period_ns = 0, .in_flight = total }, total, .{ .latencies = test_latencies[0..total], .late = test_late[0..total] });
    try std.testing.expectEqual(@as(u32, total), outcome.failures);
    try std.testing.expect(outcome.elapsed_ns >= constants.floor_wait_ns_max);
    for (test_latencies[0..total]) |latency| try std.testing.expect(latency >= constants.floor_wait_ns_max);
}
