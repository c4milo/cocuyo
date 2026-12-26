//! The engine over `cocuyo_doh` on the twin (docs/design.md §24, DoH over colibri's client, beyond
//! the model): colibri's channel against colibri's server, which answers over TLS on each scripted
//! server's HTTPS port, or over QUIC on its QUIC port. Where no QUIC server listens, the channel
//! opens TCP once its fallback delay has passed: a lookup answered over HTTP/2, one over HTTP/1.1
//! from a server that selects no protocol, and a channel that goes idle and shuts down. Where one
//! does, a lookup is answered over HTTP/3. The engine's own rig is the `io` module's, whose tests
//! link no chapulin, so this file holds a small one.
const std = @import("std");
const testing = std.testing;
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const io = @import("io");
const cocuyo_doh = @import("io_doh_channel.zig");
const cocuyo_quic = @import("cocuyo_quic");
const identity = @import("io_doh_channel_identity.zig");
const server_module = @import("io_doh_channel_server.zig");
const quic_server = @import("io_doh_channel_server_quic.zig");
const colibri_server = @import("colibri").server;

const lookups: usize = 4;
const group_buffers: usize = 16;
const Resolver = io.Resolver(.{
    .lookups = lookups,
    .group_buffers = group_buffers,
    .tcp_connections = 0,
    .doh = cocuyo_doh.Channel(.{}),
});

/// The twin's first two scripted servers, each known by a template with no port, so the channel's
/// connections go to 443 (RFC 9110 §4.2.2).
const servers: usize = 2;
const template = "https://dns.example/dns-query{?dns}";
/// A template on the twin's QUIC port, where a QUIC responder listens (`sim.Network.responders`).
const quic_template = "https://dns.example:853/dns-query{?dns}";
/// The port the QUIC server sees each datagram come from. Test-only.
const client_port: u16 = 50_000;
/// A lookup's deadline, long past the fallback delay and a handshake after it.
const timeout_s: u64 = 25;
const timeout_ns: u64 = timeout_s * std.time.ns_per_s;
/// The events one tick delivers at most, the waits a lookup takes at most, and a wait's length.
const events_max: usize = 32;
const rounds_max: usize = 512;
const wait_s: u64 = 60;
const wait_ns: u64 = wait_s * std.time.ns_per_s;
/// The connections a scripted server takes over a test, and the records it sends for one read.
const connections_per_side: usize = 2;
const sends_per_receive_max: usize = 64;

/// A scripted server's HTTPS port as colibri's server over TLS: a server for each connection, by
/// the client's socket, answering as the scripted server would, after its delay.
const Side = struct {
    const Entry = struct { socket: ?rotor.Descriptor = null, server: server_module.Server = .{} };

    index: u8,
    network: *rotor.Network,
    script: server_module.Script = .{},
    entries: [connections_per_side]Entry = @splat(.{}),
    draws: u64 = 0,

    fn responder(side: *Side) rotor.StreamResponder {
        return .{ .context = side, .opened = opened, .on_receive = on_receive };
    }

    /// A new connection, maybe on a socket an old one used: a new server for it.
    fn opened(context: *anyopaque, socket: rotor.Descriptor) void {
        const side: *Side = @ptrCast(@alignCast(context));
        for (&side.entries) |*entry| {
            if (entry.socket == socket) entry.socket = null;
        }
    }

    fn on_receive(context: *anyopaque, socket: rotor.Descriptor, bytes: []const u8, now_ns: u64) void {
        const side: *Side = @ptrCast(@alignCast(context));
        const entry = side.entry_of(socket, now_ns) orelse return;
        const answerer: server_module.Answerer = .{ .context = side, .answer = answer };
        entry.server.receive(bytes, answerer, now_ns);
        var out: [cocuyo_doh.limits.output_bytes_max]u8 = undefined;
        for (0..sends_per_receive_max) |_| {
            const len = entry.server.send(&out, answerer, now_ns);
            if (len == 0) return;
            const delay_ns = side.network.scripts[side.index].delay_ns_min;
            _ = side.network.write_stream(socket, out[0..len], now_ns + delay_ns);
        }
    }

    /// The connection from `socket`, or a new one for a socket the side has not received from.
    fn entry_of(side: *Side, socket: rotor.Descriptor, now_ns: u64) ?*Side.Entry {
        for (&side.entries) |*entry| if (entry.socket == socket) return entry;
        for (&side.entries) |*entry| {
            if (entry.socket != null) continue;
            entry.server.init(side.script, identity.unix_seconds, now_ns) catch return null;
            entry.socket = socket;
            return entry;
        }
        return null;
    }

    fn answer(context: *anyopaque, query: []const u8, out: []u8) ?usize {
        const side: *Side = @ptrCast(@alignCast(context));
        side.draws += 1;
        const script = &side.network.scripts[side.index];
        const from = rotor.Network.server_address(side.index);
        const answered = rotor.server.respond(script, &from, query, true, side.draws, out) orelse return null;
        return answered.len;
    }
};

/// A scripted server's QUIC port as colibri's server over QUIC: one endpoint takes every connection
/// there, from the socket that last spoke, and answers as the scripted server would, after its
/// delay.
const QuicSide = struct {
    index: u8,
    network: *rotor.Network,
    server: quic_server.QuicServer = .{},
    socket: ?rotor.Descriptor = null,
    draws: u64 = 0,

    fn responder(side: *QuicSide) rotor.Responder {
        return .{ .context = side, .on_receive = on_receive, .deadline = deadline, .expire = expire };
    }

    fn on_receive(context: *anyopaque, socket: rotor.Descriptor, bytes: []const u8, now_ns: u64) void {
        const side: *QuicSide = @ptrCast(@alignCast(context));
        side.socket = socket;
        const from = colibri_server.Address.init(rotor.Network.server_address(side.index).bytes[0..cocuyo.constants.address_v4_bytes], client_port);
        side.server.receive(bytes, from, .{ .context = side, .answer = answer }, now_ns);
        side.pump(now_ns);
    }

    fn deadline(context: *anyopaque) ?u64 {
        const side: *QuicSide = @ptrCast(@alignCast(context));
        return side.server.deadline();
    }

    fn expire(context: *anyopaque, now_ns: u64) void {
        const side: *QuicSide = @ptrCast(@alignCast(context));
        side.server.expire(now_ns);
        side.pump(now_ns);
    }

    /// Sends what the server has to send, each datagram after the scripted server's delay.
    fn pump(side: *QuicSide, now_ns: u64) void {
        const socket = side.socket orelse return;
        var out: [cocuyo_doh.limits.datagram_bytes_max]u8 = undefined;
        for (0..sends_per_receive_max) |_| {
            const octets = side.server.send(&out, now_ns) orelse return;
            const delay_ns = side.network.scripts[side.index].delay_ns_min;
            _ = side.network.reply(socket, side.index, octets, now_ns + delay_ns);
        }
    }

    fn answer(context: *anyopaque, query: []const u8, out: []u8) ?usize {
        const side: *QuicSide = @ptrCast(@alignCast(context));
        side.draws += 1;
        const script = &side.network.scripts[side.index];
        const from = rotor.Network.server_quic_address(side.index);
        const answered = rotor.server.respond(script, &from, query, true, side.draws, out) orelse return null;
        return answered.len;
    }
};

/// The twin, the engine over it and a side for each scripted server, on the heap: an engine holds
/// a channel of over a megabyte for each server it may ask.
const World = struct {
    loop: rotor.Loop = undefined,
    memory: [0]u8 align(rotor.memory_alignment) = undefined,
    servers: [servers]cocuyo.Server = undefined,
    config: cocuyo.Config = undefined,
    engine: Resolver = undefined,
    /// The memory of the engine's cache, a slot for each of its lookups.
    cache_memory: [cocuyo.Cache.bytes_for(lookups)]u8 = undefined,
    events: [events_max]rotor.Event = undefined,
    sides: [servers]Side = undefined,
    quic_sides: [servers]QuicSide = undefined,
    /// The stream the engine's DoH context draws from, which outlives the engine.
    stream: std.Random.ChaCha = undefined,

    fn create(seed: u64, script: server_module.Script) !*World {
        return create_over(seed, script, false);
    }

    /// A world whose servers answer over QUIC as well, on the twin's QUIC port, which their
    /// template names.
    fn create_quic(seed: u64, script: server_module.Script) !*World {
        return create_over(seed, script, true);
    }

    fn create_over(seed: u64, script: server_module.Script, quic: bool) !*World {
        const world = try testing.allocator.create(World);
        errdefer testing.allocator.destroy(world);
        world.* = .{};
        try world.loop.init(&world.memory, &.{ .operations = Resolver.loop_operations });
        world.loop.seed(seed);
        world.loop.network().server_count = servers;
        for (&world.servers, 0..) |*server, index| {
            const address = rotor.Network.server_address(@intCast(index));
            server.* = .{
                .endpoint = .{ .address = cocuyo.Address.from_v4(address.bytes[0..cocuyo.constants.address_v4_bytes].*), .port = address.port },
                .https = .{ .template = if (quic) quic_template else template },
            };
        }
        world.config = .{ .servers = &world.servers, .timeout_ns = timeout_ns, .timeout_ns_max = timeout_ns, .failover_retry_chance = 0 };
        try world.engine.init(&world.loop, &world.config, &world.cache_memory, seed, world.loop.now());
        // The engine has no context of its own (docs/design.md §16 decision 39): a test's, as a
        // consumer names its own after `init`.
        world.stream = identity.support.stream(@truncate(seed));
        world.engine.use_doh(identity.test_context(&world.stream, world.loop.now()));
        for (&world.sides, &world.quic_sides, 0..) |*side, *quic_side, index| {
            side.* = .{ .index = @intCast(index), .network = world.loop.network(), .script = script };
            world.loop.network().stream_responders[index] = side.responder();
            if (!quic) continue;
            quic_side.* = .{ .index = @intCast(index), .network = world.loop.network() };
            try quic_side.server.init(script, identity.unix_seconds, world.loop.now());
            world.loop.network().responders[index] = quic_side.responder();
        }
        return world;
    }

    /// Ends the engine, drains the loop as a host does, each event applied, and gives the memory
    /// back (docs/design.md §26, the rules that bind a host, rule 1).
    fn destroy(world: *World) !void {
        defer testing.allocator.destroy(world);
        world.engine.deinit();
        for (0..rounds_max) |_| {
            if (world.loop.in_flight() == 0) break;
            try world.step();
        } else return error.Timeout;
        world.engine.close();
        world.loop.deinit();
    }

    /// One wait of up to `wait_ns`, in ticks of rotor's longest, every event applied.
    fn step(world: *World) !void {
        var left: u64 = wait_ns;
        for (0..wait_ns / rotor.constants.wait_ns_max + 1) |_| {
            const slice = @min(left, rotor.constants.wait_ns_max);
            const count = try world.loop.tick(&world.events, slice);
            left -= slice;
            for (world.events[0..count]) |event| _ = world.engine.apply(event, world.loop.now());
            if (count > 0 or left == 0) return;
        }
    }

    /// One lookup of `name`, whose result is taken.
    fn resolve(world: *World, name: []const u8) !Resolver.Result {
        _ = try world.engine.start(&try cocuyo.Question.parse(name, .a), world.loop.now());
        for (0..rounds_max) |_| {
            if (world.engine.take(world.loop.now())) |result| {
                _ = world.engine.take(world.loop.now());
                return result;
            }
            try world.step();
        }
        return error.NoResult;
    }
};

test "a lookup through colibri's channel is answered over HTTP/2 once QUIC's datagrams go unanswered" {
    const world = try World.create(141, .{});
    const result = try world.resolve("example.com.");
    try testing.expect(result.outcome == .answer);
    // Rule 18: QUIC went first, and its fallback delay passed before TCP carried the request.
    const side = &world.sides[0];
    try testing.expectEqual(@as(usize, 1), side.entries[0].server.answered);
    try testing.expectEqual(server_module.http_2, side.entries[0].server.version.?);
    try testing.expect(world.loop.now() >= cocuyo_doh.constants.fallback_delay_ns);
    const links = &world.engine.doh.slots[0].links;
    try testing.expect(links[@intFromEnum(Resolver.Doh.Link.tcp)].state == .running);
    try world.destroy();
}

test "the engine hands a channel the value of its server's Https, and a server that requires the hybrid is answered" {
    // docs/design.md §21, TLS rule 10: the engine builds the channel's `Tls` from the template's
    // host, and copies `require_post_quantum` into it, which colibri reads as `require_pq`.
    const world = try World.create(147, .{});
    for (&world.servers) |*server| server.https.?.require_post_quantum = true;
    const result = try world.resolve("example.com.");
    try testing.expect(result.outcome == .answer);
    try testing.expect(world.engine.doh.slots[0].channel.channel_config.tls.?.require_pq);
    try world.destroy();
}

test "a server that selects no protocol answers the engine over HTTP/1.1" {
    // Rule 20: whatever version the channel comes up on carries the GET alike.
    const world = try World.create(142, .{ .selects_none = true });
    const result = try world.resolve("example.com.");
    try testing.expect(result.outcome == .answer);
    try testing.expectEqual(server_module.http_1_1, world.sides[0].entries[0].server.version.?);
    try world.destroy();
}

test "a channel with no request on it shuts down, closes its links, and says closed" {
    // Rule 24, over colibri's channel: the TCP link's connection ends with a GOAWAY and a
    // close_notify, QUIC's once its closing period has run, and the slot is free.
    const world = try World.create(143, .{});
    const result = try world.resolve("example.com.");
    try testing.expect(result.outcome == .answer);
    const slot = &world.engine.doh.slots[0];
    for (0..rounds_max) |_| {
        if (slot.state == .closed) break;
        try world.step();
    }
    try testing.expect(slot.state == .closed);
    for (&slot.links) |*link| try testing.expect(link.state == .down);
    try world.destroy();
}

test "a lookup through colibri's channel is answered over HTTP/3 by colibri's server over QUIC" {
    // Rule 18: QUIC first, and no TCP when its handshake ends before the fallback delay.
    const world = try World.create_quic(144, .{});
    const result = try world.resolve("example.com.");
    try testing.expect(result.outcome == .answer);
    try testing.expectEqual(@as(usize, 1), world.quic_sides[0].server.answered);
    const slot = &world.engine.doh.slots[0];
    try testing.expectEqual(.h3, slot.channel.connected().?.protocol);
    try testing.expect(slot.links[@intFromEnum(Resolver.Doh.Link.quic)].state == .running);
    try testing.expect(slot.links[@intFromEnum(Resolver.Doh.Link.tcp)].state == .down);
    try world.destroy();
}

test "receives that end on the events that carry their octets are read, over HTTP/2 and HTTP/3" {
    // rotor's io_uring backend can end a multishot with the event that carries octets. Here each
    // receive of a link ends on its first, and the link arms it again at the next drive.
    for ([_]bool{ false, true }, 0..) |quic, index| {
        const world = try World.create_over(145 + index, .{}, quic);
        world.loop.network().multishot_deliveries_max = 1;
        for ([_][]const u8{ "a.example.", "b.example." }) |name| {
            const result = try world.resolve(name);
            try testing.expect(result.outcome == .answer);
        }
        const link: Resolver.Doh.Link = if (quic) .quic else .tcp;
        try testing.expect(world.engine.doh.slots[0].links[@intFromEnum(link)].state == .running);
        try world.destroy();
    }
}

test "the sizes cocuyo_doh copies are the engine's and cocuyo_quic's" {
    // cocuyo_doh imports neither module, so each size it shares with one is a copy. This test
    // holds each copy to the size it copies (docs/design.md §24, New limits).
    const own = cocuyo_doh.limits;
    try testing.expectEqual(io.limits.tcp_chunk_bytes_max, own.engine_chunk_bytes_max);
    try testing.expectEqual(io.limits.buffer_bytes_max, own.datagram_bytes_max);
    try testing.expectEqual(cocuyo_quic.constants.receive_bytes_default, own.receive_bytes_max);
    // A record at its longest and one chunk after it, as a TLS connection of the engine keeps.
    try testing.expectEqual(io.limits.tls_record_in_bytes_max, own.stream_bytes_max);
}
