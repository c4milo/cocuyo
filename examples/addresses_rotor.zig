//! Resolves the IPv4 and IPv6 addresses of a host, as `getaddrinfo` does, with the hosts file and the
//! DNS servers of the system (docs/design.md §16 decision 73).
//!
//! In your own program, import `cocuyo_rotor` in place of `io`, and print the addresses without
//! `answer_text.zig`.
//!
//!     zig build example-addresses-rotor -- example.com
const std = @import("std");
const rotor = @import("rotor");
const io = @import("io");
const answer_text = @import("answer_text.zig");

const HostResolver = io.HostResolver;

const reactor_options: HostResolver.Reactor.Options = .{ .loop = .{ .operations = HostResolver.loop_operations } };
var reactor_memory: [HostResolver.Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: HostResolver.Reactor = undefined;
var resolver: HostResolver = undefined;

const timeout_ns = 10_000_000_000;

pub fn main(init: std.process.Init) !void {
    const arguments = try init.minimal.args.toSlice(init.arena.allocator());
    if (arguments.len != 2) {
        std.debug.print("usage: addresses-rotor <name>\n", .{});
        std.process.exit(2);
    }
    try reactor.init(&reactor_memory, &reactor_options);
    defer reactor.deinit();
    resolver.init(init.io, &reactor, .{ .environment = init.environ_map });
    defer resolver.deinit();
    for (try resolver.resolve(arguments[1], timeout_ns)) |*address| answer_text.address_line(arguments[1], address, null);
}
