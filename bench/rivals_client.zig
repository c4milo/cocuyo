//! The Zig side of the rivals' comparison (bench/rivals/README.md): one row of lookups by cocuyo's
//! engine over rotor, by c-ares with its event thread, or by the C library's `getaddrinfo` on a
//! pool of threads, against the responder at `port` on the loopback.
//!
//!     bench-rivals-client <cocuyo|c-ares|getaddrinfo> <port> <period_ns> <in_flight> <total> <warm_up>
//!
//! `warm_up` lookups run first, unmeasured, then `total` lookups, lookup `index` due `index`
//! periods after the row began with at most `in_flight` out at once. It prints one line of JSON,
//! the same line the Go and hickory clients print, which bench/rivals/run.py reads. `getaddrinfo`
//! reads its server from `/etc/resolv.conf` and ignores `port`.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const constants = @import("end_to_end/constants.zig");
const schedule_module = @import("end_to_end/schedule.zig");
const rotor_loop = @import("end_to_end/rotor_loop.zig");
const cares_loop = @import("end_to_end/cares_loop.zig");
const getaddrinfo_loop = @import("end_to_end/getaddrinfo_loop.zig");
const memset = @import("memset.zig");
const Schedule = schedule_module.Schedule;
const Outcome = schedule_module.Outcome;
const Record = schedule_module.Record;
const c = @cImport(@cInclude("ares.h"));

// On Linux under Zig 0.16 the program's `memset` is `bench/memset.zig`'s, which says why.
comptime {
    if (memset.needed) @export(&memset.memset, .{ .name = "memset" });
}

const Stack = enum { cocuyo, @"c-ares", getaddrinfo };

var latencies: [constants.lookups_total]u64 = undefined;
var late: [constants.lookups_total]u64 = undefined;

pub fn main(init: std.process.Init) !void {
    const arguments = try init.minimal.args.toSlice(init.arena.allocator());
    if (arguments.len != 7) {
        std.debug.print("usage: bench-rivals-client <cocuyo|c-ares|getaddrinfo> <port> <period_ns> <in_flight> <total> <warm_up>\n", .{});
        return error.Usage;
    }
    const stack = std.meta.stringToEnum(Stack, arguments[1]) orelse return error.UnknownStack;
    const port = try std.fmt.parseInt(u16, arguments[2], 10);
    const schedule: Schedule = .{
        .period_ns = try std.fmt.parseInt(u64, arguments[3], 10),
        .in_flight = try std.fmt.parseInt(u32, arguments[4], 10),
    };
    const total = try std.fmt.parseInt(u32, arguments[5], 10);
    const warm_up = try std.fmt.parseInt(u32, arguments[6], 10);
    if (schedule.in_flight < 1 or schedule.in_flight > constants.in_flight_max) return error.InFlightOutOfRange;
    if (total < 1 or total > constants.lookups_total or warm_up > constants.lookups_total) return error.TotalOutOfRange;

    const record: Record = .{ .latencies = &latencies, .late = &late };
    if (warm_up > 0) _ = try run(stack, port, .{ .period_ns = 0, .in_flight = schedule.in_flight }, warm_up, record);
    const before = usage();
    const outcome = try run(stack, port, schedule, total, record);
    const after = usage();
    var buffer: [constants.report_bytes_max]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    try report(&out.interface, stack, outcome, latencies[0..total], after.cpu_ns - before.cpu_ns, after.rss_kib);
    try out.interface.flush();
}

fn run(stack: Stack, port: u16, schedule: Schedule, total: u32, record: Record) !Outcome {
    return switch (stack) {
        .cocuyo => rotor_loop.run(port, schedule, total, record, .distinct),
        .@"c-ares" => cares_loop.run(port, schedule, total, record, .distinct),
        .getaddrinfo => getaddrinfo_loop.run(schedule, total, record, .distinct),
    };
}

const Usage = struct { cpu_ns: u64, rss_kib: u64 };

/// The CPU time of every thread of the process, and its peak resident set.
fn usage() Usage {
    var value: std.c.rusage = undefined;
    assert(std.c.getrusage(std.c.rusage.SELF, &value) == 0);
    const rss: u64 = @intCast(value.maxrss);
    return .{
        .cpu_ns = nanoseconds(value.utime) + nanoseconds(value.stime),
        // macOS counts the peak in bytes, and Linux in KiB.
        .rss_kib = if (builtin.os.tag == .macos) rss / constants.bytes_per_kib else rss,
    };
}

fn nanoseconds(time: std.c.timeval) u64 {
    return @as(u64, @intCast(time.sec)) * constants.ns_per_s + @as(u64, @intCast(time.usec)) * constants.ns_per_us;
}

fn version(stack: Stack) []const u8 {
    return switch (stack) {
        // bench/rivals/run.py names cocuyo's version, from the tree it built.
        .cocuyo => "",
        .@"c-ares" => std.mem.span(c.ares_version(null)),
        .getaddrinfo => getaddrinfo_loop.version(),
    };
}

fn at_permille(sorted: []const u64, permille: u32) u64 {
    assert(sorted.len > 0);
    assert(permille < constants.permille);
    return sorted[sorted.len * permille / constants.permille];
}

fn report(out: *std.Io.Writer, stack: Stack, outcome: Outcome, measured: []u64, cpu_ns: u64, rss_kib: u64) !void {
    std.mem.sort(u64, measured, {}, std.sort.asc(u64));
    try out.print("{{\"lookups\": {d}, \"elapsed_ns\": {d}, \"failures\": {d}, \"p50_ns\": {d}, \"p99_ns\": {d}, \"p999_ns\": {d}, \"max_ns\": {d}, \"cpu_ns\": {d}, \"rss_kib\": {d}, \"version\": \"{s}\"}}\n", .{
        measured.len,
        outcome.elapsed_ns,
        outcome.failures,
        at_permille(measured, constants.permille_median),
        at_permille(measured, constants.permille_p99),
        at_permille(measured, constants.permille_p999),
        measured[measured.len - 1],
        cpu_ns,
        rss_kib,
        version(stack),
    });
}
