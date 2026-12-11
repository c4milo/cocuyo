//! The Zig side of the rivals' comparison (bench/rivals/README.md): one row of lookups by cocuyo's
//! engine over rotor, by c-ares with its event thread, by the C library's `getaddrinfo` on a pool
//! of threads, or by the floor, raw queries with no resolver, against the responder at `port`.
//!
//!     bench-rivals-client <cocuyo|c-ares|getaddrinfo|floor> <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>
//!
//! `warm_up` lookups run first, unmeasured, then `total` lookups, lookup `index` due `index`
//! periods after the row began with at most `in_flight` out at once. On Linux it reads the CPU
//! time of process `responder_pid` before and after the measured row; 0 names no process. It
//! prints one line of JSON,
//! the same line the Go and hickory clients print, which bench/rivals/run.py reads. `getaddrinfo`
//! reads its server from `/etc/resolv.conf` and ignores `port`.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const constants = @import("end_to_end/constants.zig");
const schedule_module = @import("end_to_end/schedule.zig");
const rotor_loop = @import("end_to_end/rotor_loop.zig");
const cares_loop = @import("end_to_end/cares_loop.zig");
const getaddrinfo_loop = @import("end_to_end/getaddrinfo_loop.zig");
const floor_loop = @import("end_to_end/floor_loop.zig");
const memset = @import("memset.zig");
const Schedule = schedule_module.Schedule;
const Outcome = schedule_module.Outcome;
const Record = schedule_module.Record;
const c = @cImport(@cInclude("ares.h"));

// On Linux under Zig 0.16 the program's `memset` is `bench/memset.zig`'s, which says why.
comptime {
    if (memset.needed) @export(&memset.memset, .{ .name = "memset" });
}

const Stack = enum { cocuyo, @"c-ares", getaddrinfo, floor };

var latencies: [constants.rivals_lookups_max]u64 = undefined;
var late: [constants.rivals_lookups_max]u64 = undefined;
/// cocuyo's cache. Each row builds a new engine, which clears it.
var cache_memory: [cocuyo.Cache.bytes_for(constants.rivals_cache_entries)]u8 = undefined;

pub fn main(init: std.process.Init) !void {
    const arguments = try init.minimal.args.toSlice(init.arena.allocator());
    if (arguments.len != 8) {
        std.debug.print("usage: bench-rivals-client <cocuyo|c-ares|getaddrinfo|floor> <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>\n", .{});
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
    const responder_pid = try std.fmt.parseInt(u32, arguments[7], 10);
    if (schedule.in_flight < 1 or schedule.in_flight > constants.in_flight_max) return error.InFlightOutOfRange;
    if (total < 1 or total > constants.rivals_lookups_max or warm_up > constants.rivals_lookups_max) return error.TotalOutOfRange;
    // Linux lets a timer of this thread fire up to 50 µs late by default, and that would add to
    // each lookup's lateness. The threads the row starts take the value from this one.
    if (builtin.os.tag == .linux) _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_TIMERSLACK), 1, 0, 0, 0);

    const record: Record = .{ .latencies = &latencies, .late = &late };
    if (warm_up > 0) _ = try run(stack, port, .{ .period_ns = 0, .in_flight = schedule.in_flight }, warm_up, record);
    const before = usage();
    const responder_before = responder_ns(responder_pid);
    const outcome = try run(stack, port, schedule, total, record);
    const responder_after = responder_ns(responder_pid);
    const after = usage();
    var buffer: [constants.report_bytes_max]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    try report(&out.interface, stack, outcome, .{ .latencies = latencies[0..total], .late = late[0..total] }, .{
        .cpu_ns = after.cpu_ns - before.cpu_ns,
        .rss_kib = after.rss_kib,
        .responder_ns = responder_after - responder_before,
    });
    try out.interface.flush();
}

fn run(stack: Stack, port: u16, schedule: Schedule, total: u32, record: Record) !Outcome {
    return switch (stack) {
        .cocuyo => rotor_loop.run_with_cache(port, schedule, total, record, .distinct, &cache_memory),
        .@"c-ares" => cares_loop.run(port, schedule, total, record, .distinct),
        .getaddrinfo => getaddrinfo_loop.run(schedule, total, record, .distinct),
        .floor => floor_loop.run(port, schedule, total, record),
    };
}

const Usage = struct { cpu_ns: u64, rss_kib: u64 };

/// The CPU time of every thread of the process, and the peak resident set of this program.
fn usage() Usage {
    var value: std.c.rusage = undefined;
    assert(std.c.getrusage(std.c.rusage.SELF, &value) == 0);
    return .{
        .cpu_ns = nanoseconds(value.utime) + nanoseconds(value.stime),
        // macOS counts `maxrss` in bytes. Only Linux's numbers are published.
        .rss_kib = if (builtin.os.tag == .linux) peak_kib() else @as(u64, @intCast(value.maxrss)) / constants.bytes_per_kib,
    };
}

/// The peak resident set of this program, in KiB. Linux's `ru_maxrss` keeps the peak the process
/// had before its `exec`: run from a Python of 100 MiB, a client of 4 MiB reported 110 MiB. A new
/// program starts `VmHWM` afresh.
fn peak_kib() u64 {
    var status: [constants.proc_status_bytes]u8 = undefined;
    return vm_hwm_kib(read_proc("/proc/self/status", &status)) orelse @panic("/proc/self/status has no VmHWM line");
}

/// The CPU time of process `pid` so far, in nanoseconds: the first field of Linux's
/// `/proc/<pid>/schedstat`. It is 0 for `pid` 0, and on a system that is not Linux.
fn responder_ns(pid: u32) u64 {
    if (builtin.os.tag != .linux or pid == 0) return 0;
    var path: [constants.name_bytes]u8 = undefined;
    const name = std.fmt.bufPrintZ(&path, "/proc/{d}/schedstat", .{pid}) catch unreachable;
    var text: [constants.proc_status_bytes]u8 = undefined;
    return schedstat_ns(read_proc(name, &text)) orelse @panic("/proc/<pid>/schedstat has no CPU time");
}

/// The first field of a `schedstat` file: the nanoseconds the process ran.
fn schedstat_ns(text: []const u8) ?u64 {
    const end = std.mem.indexOfScalar(u8, text, ' ') orelse return null;
    return std.fmt.parseInt(u64, text[0..end], 10) catch null;
}

/// The start of the file at `path`, read into `buffer`.
fn read_proc(path: [*:0]const u8, buffer: []u8) []const u8 {
    const fd = std.c.open(path, .{ .ACCMODE = .RDONLY });
    assert(fd >= 0);
    defer _ = std.c.close(fd);
    var len: usize = 0;
    while (len < buffer.len) {
        const got = std.c.read(fd, buffer[len..].ptr, buffer.len - len);
        assert(got >= 0);
        if (got == 0) break;
        len += @intCast(got);
    }
    return buffer[0..len];
}

/// The value of the `VmHWM:` line of `/proc/self/status`, which Linux writes in kB.
fn vm_hwm_kib(status: []const u8) ?u64 {
    const key = "\nVmHWM:";
    const start = std.mem.indexOf(u8, status, key) orelse return null;
    const rest = std.mem.trimStart(u8, status[start + key.len ..], " \t");
    const end = std.mem.indexOfAny(u8, rest, " \n") orelse return null;
    return std.fmt.parseInt(u64, rest[0..end], 10) catch null;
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
        .floor => "",
    };
}

fn at_permille(sorted: []const u64, permille: u32) u64 {
    assert(sorted.len > 0);
    assert(permille < constants.permille);
    return sorted[sorted.len * permille / constants.permille];
}

/// Prints the row's line of JSON. Sorts both arrays of `measured`, which the row is done with.
/// What the process and the responder used over the measured row.
const Used = struct { cpu_ns: u64, rss_kib: u64, responder_ns: u64 };

fn report(out: *std.Io.Writer, stack: Stack, outcome: Outcome, measured: Record, used: Used) !void {
    std.mem.sort(u64, measured.latencies, {}, std.sort.asc(u64));
    std.mem.sort(u64, measured.late, {}, std.sort.asc(u64));
    try out.print("{{\"lookups\": {d}, \"elapsed_ns\": {d}, \"failures\": {d}, \"p50_ns\": {d}, \"p99_ns\": {d}, \"p999_ns\": {d}, \"max_ns\": {d}, \"late_p99_ns\": {d}, \"cpu_ns\": {d}, \"rss_kib\": {d}, \"responder_ns\": {d}, \"version\": \"{s}\"}}\n", .{
        measured.latencies.len,
        outcome.elapsed_ns,
        outcome.failures,
        at_permille(measured.latencies, constants.permille_median),
        at_permille(measured.latencies, constants.permille_p99),
        at_permille(measured.latencies, constants.permille_p999),
        measured.latencies[measured.latencies.len - 1],
        at_permille(measured.late, constants.permille_p99),
        used.cpu_ns,
        used.rss_kib,
        used.responder_ns,
        version(stack),
    });
}

test "the peak resident set is read from the VmHWM line, and not from VmPeak's" {
    const status = "Name:\tclient\nVmPeak:\t  901234 kB\nVmHWM:\t    4180 kB\nVmRSS:\t    4000 kB\n";
    try std.testing.expectEqual(@as(?u64, 4180), vm_hwm_kib(status));
    try std.testing.expectEqual(@as(?u64, null), vm_hwm_kib("Name:\tclient\nVmRSS:\t 4000 kB\n"));
}

test "the responder's CPU time is the first field of its schedstat" {
    try std.testing.expectEqual(@as(?u64, 123456789), schedstat_ns("123456789 4567 89\n"));
    try std.testing.expectEqual(@as(?u64, null), schedstat_ns("123456789"));
    try std.testing.expectEqual(@as(u64, 0), responder_ns(0));
}

test {
    _ = floor_loop;
    _ = getaddrinfo_loop;
}
