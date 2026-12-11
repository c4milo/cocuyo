//! The C library's side of the rivals' comparison (bench/rivals/README.md): `getaddrinfo(3)` on a
//! pool of threads, one thread for each lookup the schedule lets out at once, since each call
//! blocks its thread until it has an answer. Each thread takes the next lookup, waits until it is
//! due, and asks for its A record. The C library reads its server from `/etc/resolv.conf`, which
//! names no port: bench/rivals/run.py runs this in a mount namespace whose `resolv.conf` names the
//! responder, on port 53.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const harness = @import("../harness.zig");
const constants = @import("constants.zig");
const schedule_module = @import("schedule.zig");
const kernel = @import("kernel.zig");
const Schedule = schedule_module.Schedule;
const Outcome = schedule_module.Outcome;
const Record = schedule_module.Record;
const Names = schedule_module.Names;
const c = @cImport({
    @cInclude("netdb.h");
    @cInclude("sys/socket.h");
});

/// The version of glibc, where the program links glibc.
pub fn version() []const u8 {
    if (builtin.os.tag == .linux and builtin.abi.isGnu()) {
        const gnu = struct {
            extern "c" fn gnu_get_libc_version() [*:0]const u8;
        };
        return std.mem.span(gnu.gnu_get_libc_version());
    }
    return "the system's";
}

/// What the threads of one row share.
const Row = struct {
    schedule: Schedule,
    begin_ns: u64,
    total: u32,
    record: Record,
    names: Names,
    /// 0 until every thread exists and `begin_ns` is read; the threads sleep on it until then.
    started: std.atomic.Value(u32) = .init(0),
    next: std.atomic.Value(u32) = .init(0),
    failures: std.atomic.Value(u32) = .init(0),
};

/// Runs `total` lookups, each started when `schedule` says it is due, and writes each one's
/// latency and lateness into `record`.
pub fn run(schedule: Schedule, total: u32, record: Record, names: Names) !Outcome {
    assert(schedule.in_flight >= 1 and schedule.in_flight <= constants.in_flight_max);
    assert(record.holds(total));
    const kernel_before = kernel.read();
    var row: Row = .{ .schedule = schedule, .begin_ns = 0, .total = total, .record = record, .names = names };
    var threads: [constants.in_flight_max]std.Thread = undefined;
    var spawned: u32 = 0;
    // A thread that started runs the row to its end once the row starts, so a failed spawn
    // starts the row and still waits for each thread.
    errdefer {
        start(&row);
        for (threads[0..spawned]) |thread| thread.join();
    }
    while (spawned < schedule.in_flight) : (spawned += 1) {
        // Zig's default stack. glibc's resolver keeps large buffers on its thread's stack, and a
        // frame larger than the guard page can step over it into another thread's memory.
        threads[spawned] = try std.Thread.spawn(.{}, lookups, .{&row});
    }
    // The row starts once each thread exists, so the time to create them is no lookup's lateness.
    start(&row);
    for (threads[0..spawned]) |thread| thread.join();
    return .{
        .elapsed_ns = harness.now_ns() - row.begin_ns,
        .failures = row.failures.load(.acquire),
        .in_flight_peak = schedule.in_flight,
        .hits = 0,
        .kernel = kernel.since(kernel_before, kernel.read()),
    };
}

/// Reads the row's start, and wakes each thread that sleeps until it.
fn start(row: *Row) void {
    row.begin_ns = harness.now_ns();
    row.started.store(1, .release);
    std.Io.Threaded.global_single_threaded.io().futexWake(u32, &row.started.raw, constants.in_flight_max);
}

/// One thread: sleeps until the row starts, then takes lookups in turn until none is left.
fn lookups(row: *Row) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    // A wake can come early, so the thread looks again: bounded by `start`, which every run makes.
    while (row.started.load(.acquire) == 0) io.futexWaitUncancelable(u32, &row.started.raw, 0);
    while (true) {
        const index = row.next.fetchAdd(1, .monotonic);
        if (index >= row.total) return;
        const due = row.schedule.due_ns(row.begin_ns, index);
        wait_until(due);
        row.record.late[index] = harness.now_ns() - due;
        if (!lookup(row.names.number(index))) _ = row.failures.fetchAdd(1, .monotonic);
        row.record.latencies[index] = harness.now_ns() - due;
    }
}

/// Asks for the A record of name `number`, and says whether an address came back.
fn lookup(number: u32) bool {
    var text: [constants.name_bytes]u8 = undefined;
    const name = std.fmt.bufPrintZ(&text, "h{d}.example.", .{number}) catch unreachable;
    var hints = std.mem.zeroes(c.struct_addrinfo);
    hints.ai_family = c.AF_INET;
    hints.ai_socktype = c.SOCK_DGRAM;
    var result: ?*c.struct_addrinfo = null;
    const status = c.getaddrinfo(name.ptr, null, &hints, &result);
    if (result) |list| c.freeaddrinfo(list);
    return status == 0;
}

fn wait_until(due_ns: u64) void {
    while (true) {
        const wait = due_ns -| harness.now_ns();
        if (wait == 0) return;
        const request: std.c.timespec = .{
            .sec = @intCast(wait / constants.ns_per_s),
            .nsec = @intCast(wait % constants.ns_per_s),
        };
        _ = std.c.nanosleep(&request, null);
    }
}

test "no thread takes a lookup before the row starts, and each one takes them once it has" {
    var row: Row = .{ .schedule = .{ .period_ns = 0, .in_flight = 2 }, .begin_ns = 0, .total = 0, .record = undefined, .names = .distinct };
    var threads: [2]std.Thread = undefined;
    for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, lookups, .{&row});
    // Long enough for a thread that does not wait to take its first index.
    const pause: std.c.timespec = .{ .sec = 0, .nsec = 20 * constants.ns_per_ms };
    _ = std.c.nanosleep(&pause, null);
    try std.testing.expectEqual(@as(u32, 0), row.next.load(.acquire));
    start(&row);
    for (threads) |thread| thread.join();
    try std.testing.expectEqual(@as(u32, 2), row.next.load(.acquire));
    try std.testing.expect(row.begin_ns > 0);
}
