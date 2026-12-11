//! The responder of the rivals' comparison (bench/rivals/README.md): the end-to-end comparison's
//! responder as a program of its own, so that clients in other languages ask it too. It binds
//! `port` on 127.0.0.1, 0 for a port the kernel chooses, prints `listening on port <port>`, and
//! answers each query with one A record for the name it asked, until it is killed. On Linux it
//! reads and answers `responder_batch` datagrams a call, so that it keeps up with every client:
//! one datagram a call used 52% of its core at 215,620 lookups a second.
//!
//!     bench-rivals-responder <port>
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const constants = @import("end_to_end/constants.zig");
const responder = @import("end_to_end/responder.zig");
const udp = @import("end_to_end/udp.zig");
const memset = @import("memset.zig");

// On Linux under Zig 0.16 the program's `memset` is `bench/memset.zig`'s, which says why.
comptime {
    if (memset.needed) @export(&memset.memset, .{ .name = "memset" });
}

pub fn main(init: std.process.Init) !void {
    const arguments = try init.minimal.args.toSlice(init.arena.allocator());
    if (arguments.len != 2) {
        std.debug.print("usage: bench-rivals-responder <port>\n", .{});
        return error.Usage;
    }
    const socket = try udp.open(try std.fmt.parseInt(u16, arguments[1], 10));
    defer udp.close(socket);
    var buffer: [constants.report_bytes_max]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    try out.interface.print("listening on port {d}\n", .{udp.port_of(socket)});
    try out.interface.flush();
    if (builtin.os.tag == .linux) serve_batched(socket);
    var query: [constants.datagram_bytes_max]u8 = undefined;
    var reply: [constants.datagram_bytes_max]u8 = undefined;
    var from: udp.Address = undefined;
    // Bounded by the process's life: bench/rivals/run.py kills it once the last row has run.
    while (true) {
        const bytes = udp.receive(socket, &query, &from) orelse continue;
        const len = responder.build_reply(bytes, &reply) orelse continue;
        udp.send(socket, reply[0..len], &from) catch continue;
    }
}

/// Answers queries until the process is killed: each `recvmmsg` reads up to `responder_batch`
/// datagrams, waiting for the first alone, and one `sendmmsg` answers them.
fn serve_batched(socket: udp.Socket) noreturn {
    const batch = constants.responder_batch;
    var queries: [batch][constants.datagram_bytes_max]u8 = undefined;
    var replies: [batch][constants.datagram_bytes_max]u8 = undefined;
    var from: [batch]udp.Address = undefined;
    var query_iov: [batch]std.posix.iovec = undefined;
    var reply_iov: [batch]std.posix.iovec = undefined;
    var inbound: [batch]linux.mmsghdr = undefined;
    var outbound: [batch]linux.mmsghdr = undefined;
    for (0..batch) |index| {
        query_iov[index] = .{ .base = &queries[index], .len = constants.datagram_bytes_max };
        inbound[index] = message(&from[index], &query_iov[index]);
    }
    // Bounded by the process's life: bench/rivals/run.py kills it once the last row has run.
    while (true) {
        // The kernel writes each address's length back, so each call sets it again.
        for (&inbound) |*each| each.hdr.namelen = @sizeOf(udp.Address);
        const got = linux.recvmmsg(socket, &inbound, batch, linux.MSG.WAITFORONE, null);
        if (linux.errno(got) != .SUCCESS) continue;
        var count: u32 = 0;
        for (inbound[0..got], 0..) |each, index| {
            const len = responder.build_reply(queries[index][0..each.len], &replies[count]) orelse continue;
            reply_iov[count] = .{ .base = &replies[count], .len = len };
            outbound[count] = message(&from[index], &reply_iov[count]);
            count += 1;
        }
        var sent: u32 = 0;
        // A send that takes part of the batch is called again for the rest; one that fails drops it.
        while (sent < count) {
            const done = linux.sendmmsg(socket, outbound[sent..].ptr, count - sent, 0);
            if (linux.errno(done) != .SUCCESS or done == 0) break;
            sent += @intCast(done);
        }
    }
}

/// One datagram of a batch: its peer's address and its one buffer.
fn message(address: *udp.Address, buffer: *std.posix.iovec) linux.mmsghdr {
    return .{
        .hdr = .{ .name = @ptrCast(address), .namelen = @sizeOf(udp.Address), .iov = @ptrCast(buffer), .iovlen = 1, .control = null, .controllen = 0, .flags = 0 },
        .len = 0,
    };
}
