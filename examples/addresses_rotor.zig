//! The addresses of a host, as `getaddrinfo` gives them: from the hosts file or from the DNS servers
//! of the system, IPv4 and IPv6 together, in the order of RFC 6724 (docs/design.md §19 step 14, §16
//! decision 72). The engine sends the questions on rotor's loop.
//!
//!     zig build example-addresses-rotor -- example.com
const std = @import("std");
const cocuyo = @import("cocuyo");
const cocuyo_system = @import("cocuyo_system");
const rotor = @import("rotor");
const io = @import("io");
const answer_text = @import("answer_text.zig");

/// One address lookup has two questions in flight at most, one for each family.
const Resolver = io.Resolver(.{
    .lookups = 2,
    .tag = io.constants.tag_default,
    .reactor = .hosted,
    .group_buffers = io.constants.group_buffers_default,
    .tcp_connections = io.constants.tcp_connections_default,
    .tcp_group_buffers = io.constants.tcp_group_buffers_default,
    .requests = null,
    .tcp_message_bytes = io.limits.tcp_message_bytes_max,
    .tls = io.tls.None,
    .quic = io.quic.None,
    .doh = io.channel.None,
});

const loop_options: rotor.Loop.Options = .{ .operations = Resolver.loop_operations };
var loop_memory: [rotor.Loop.memory_bytes(&loop_options)]u8 align(rotor.memory_alignment) = undefined;
var loop: rotor.Loop = undefined;
var engine: Resolver = undefined;
var lookup: cocuyo.AddressLookup = undefined;

const tick_ns = 100_000_000;
const ticks_max = 600;
const events_max = 16;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const arguments = try init.minimal.args.toSlice(arena);
    if (arguments.len != 2) {
        std.debug.print("usage: addresses-rotor <name>\n", .{});
        std.process.exit(2);
    }
    const storage = try arena.create(cocuyo_system.Storage);
    const settings = try cocuyo_system.read(init.io, init.environ_map, storage, .{});
    var seed: [@sizeOf(u64)]u8 = undefined;
    try init.io.randomSecure(&seed);

    try loop.init(&loop_memory, &loop_options);
    defer loop.deinit();
    var events: [events_max]rotor.Event = undefined;
    // The first tick sets the loop's clock.
    _ = try loop.tick(&events, 0);
    try engine.init(&loop, &settings.config, null, std.mem.readInt(u64, &seed, .little), loop.now_ns());
    defer {
        engine.deinit();
        loop.drain(&events) catch {};
        engine.close();
    }

    try engine.start_addresses(&lookup, &settings.hosts, arguments[1], null, .{}, loop.now_ns());
    try run(&events);
    switch (lookup.outcome().?) {
        .answered => |info| for (info.addresses) |*address| answer_text.address_line(arguments[1], address, info.ttl_seconds),
        .failed => |failure| {
            std.debug.print("{s}: {t}\n", .{ arguments[1], failure.err });
            std.process.exit(1);
        },
    }
}

/// Ticks the loop until the lookup has ended. Each result that the engine gives goes to the lookup.
fn run(events: []rotor.Event) !void {
    for (0..ticks_max) |_| {
        while (engine.take(loop.now_ns())) |result| {
            std.debug.assert(engine.advance_addresses(&lookup, &result, loop.now_ns()));
        }
        if (lookup.outcome() != null) return;
        const count = try loop.tick(events, tick_ns);
        for (events[0..count]) |event| _ = engine.apply(event, loop.now_ns());
    }
    return error.NoOutcome;
}
