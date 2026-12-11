//! The responder of the rivals' comparison (bench/rivals/README.md): the end-to-end comparison's
//! responder as a program of its own, so that clients in other languages ask it too. It binds
//! `port` on 127.0.0.1, 0 for a port the kernel chooses, prints `listening on port <port>`, and
//! answers each query with one A record for the name it asked, until it is killed.
//!
//!     bench-rivals-responder <port>
const std = @import("std");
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
