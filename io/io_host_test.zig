//! Tests of `HostResolver` on a rotor reactor, with a DNS server on the loopback (docs/design.md §16
//! decision 73). `zig build test-io-rotor` runs them.
const std = @import("std");
const testing = std.testing;
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const responder = @import("responder");
const HostResolver = @import("io_host.zig").HostResolver;

const Rcode = @import("wire").constants.Rcode;
const Io = std.Io;
const Address = cocuyo.Address;
const options: HostResolver.Reactor.Options = .{ .loop = .{ .operations = HostResolver.loop_operations } };
const datagram_bytes: usize = 1500;
const timeout_ns: u64 = 10_000_000_000;
const short_timeout_ns: u64 = 200_000_000;
/// A shorter time than the one after which the engine tries the second server.
const first_server_timeout_ns: u64 = 1_000_000_000;
const queries_max: usize = 1000;
/// The octet of a reply that has the response code (RFC 1035 §4.1.1).
const rcode_at: usize = 3;
/// The octets from the last one of the query type to the end of a reply: that octet, 2 of the class
/// and 16 of the answer record.
const qtype_from_end: usize = 19;
const qtype_aaaa: u8 = 28;
const server_count: usize = 2;
const hosts_text = "192.0.2.7 box.example\n2001:db8::7 box.example\n";
/// The address in each answer of `responder`.
const answer_address = Address.parse("192.0.2.1").?;

/// How the server replies. `suffix` is in each name that exists. If it is null, every name exists.
const Script = struct {
    rcode: Rcode = .no_error,
    suffix: ?[]const u8 = null,
    /// Whether the server sends no reply to an AAAA query.
    drops_aaaa: bool = false,
};

fn serve(io: Io, socket: *const Io.net.Socket, script: Script) !void {
    for (0..queries_max) |_| {
        var query: [datagram_bytes]u8 = undefined;
        var reply: [datagram_bytes]u8 = undefined;
        const message = try socket.receive(io, &query);
        const length = responder.build_reply(message.data, &reply) orelse continue;
        if (script.drops_aaaa and reply[length - qtype_from_end] == qtype_aaaa) continue;
        const exists = if (script.suffix) |suffix| std.ascii.indexOfIgnoreCase(message.data, suffix) != null else true;
        // The code is in the low four bits of this octet.
        reply[rcode_at] |= @intFromEnum(if (exists) script.rcode else .name_error);
        try socket.send(io, &message.from, reply[0..length]);
    }
}

const Fixture = struct {
    memory: [HostResolver.Reactor.memory_bytes(&options)]u8 align(rotor.memory_alignment),
    reactor: HostResolver.Reactor,
    resolver: HostResolver,
    socket: Io.net.Socket,
    server_task: ?Io.Future(@typeInfo(@TypeOf(serve)).@"fn".return_type.?),
    hosts: cocuyo.hosts.Storage,
    servers: [1]cocuyo.Server,

    /// With a null `script`, the DNS server does not reply.
    fn create(script: ?Script, host_options: HostResolver.Options) !*Fixture {
        const fixture = try testing.allocator.create(Fixture);
        errdefer testing.allocator.destroy(fixture);
        const local: Io.net.IpAddress = try .parse("127.0.0.1", 0);
        fixture.socket = try local.bind(testing.io, .{ .mode = .dgram });
        errdefer fixture.socket.close(testing.io);
        fixture.servers = .{.{ .endpoint = .{ .address = Address.parse("127.0.0.1").?, .port = fixture.socket.address.getPort() } }};
        fixture.hosts = .{};
        try fixture.reactor.init(&fixture.memory, &options);
        errdefer fixture.reactor.deinit();
        var with_settings = host_options;
        with_settings.settings = .{
            .config = .{ .servers = &fixture.servers, .search = &.{} },
            .hosts = cocuyo.hosts.parse(hosts_text, &fixture.hosts),
        };
        fixture.resolver.init(testing.io, &fixture.reactor, with_settings);
        fixture.server_task = null;
        if (script) |given| try fixture.start_server(given);
        return fixture;
    }

    fn start_server(fixture: *Fixture, script: Script) !void {
        fixture.server_task = try testing.io.concurrent(serve, .{ testing.io, &fixture.socket, script });
    }

    fn destroy(fixture: *Fixture) void {
        fixture.resolver.deinit();
        fixture.reactor.deinit();
        if (fixture.server_task) |*server_task| server_task.cancel(testing.io) catch {};
        fixture.socket.close(testing.io);
        testing.allocator.destroy(fixture);
    }

    fn expect(fixture: *Fixture, name: []const u8, expected: []const Address) !void {
        try testing.expectEqualSlices(Address, expected, try fixture.resolver.resolve(name, timeout_ns));
    }

    fn expect_error(fixture: *Fixture, name: []const u8, expected: HostResolver.Error) !void {
        try testing.expectError(expected, fixture.resolver.resolve(name, timeout_ns));
    }

    fn config(fixture: *Fixture) *cocuyo.Config {
        return &fixture.resolver.settings.?.config;
    }
};

test "decision 73: resolve returns the addresses of a host, and can run again" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    for (0..2) |_| try fixture.expect("server.example", &.{answer_address});
}

test "decision 73: an address and a name in the hosts file need no socket" {
    const fixture: *Fixture = try .create(null, .{});
    defer fixture.destroy();
    try fixture.expect("192.0.2.9", &.{Address.parse("192.0.2.9").?});
    try fixture.expect("box.example", &.{ Address.parse("2001:db8::7").?, Address.parse("192.0.2.7").? });
    try testing.expect(fixture.resolver.engine_state == .stopped);
}

test "decision 73: the settings can put DNS before the hosts file" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    fixture.config().lookups = &.{ .dns, .file };
    try fixture.expect("box.example", &.{answer_address});
}

test "decision 73: without DNS in the settings, resolve opens no socket" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    fixture.config().lookups = &.{.file};
    try fixture.expect_error("server.example", error.HostNotFound);
    try testing.expect(fixture.resolver.engine_state == .stopped);
}

test "decision 73: each failure has its own error" {
    for ([_]struct { Rcode, HostResolver.Error }{
        .{ .name_error, error.HostNotFound },
        .{ .server_failure, error.ServersFailed },
    }) |case| {
        const fixture: *Fixture = try .create(.{ .rcode = case[0] }, .{});
        defer fixture.destroy();
        try fixture.expect_error("server.example", case[1]);
    }
}

test "decision 73: an invalid name is an error" {
    const fixture: *Fixture = try .create(null, .{});
    defer fixture.destroy();
    for ([_][]const u8{ "a" ** 64 ++ ".example", "" }) |name| try fixture.expect_error(name, error.InvalidName);
}

test "decision 73: without use_search_list, resolve queries only the name as written" {
    const suffixes = [_]cocuyo.Name{try cocuyo.Name.parse("found.")};
    for ([_]bool{ true, false }) |use_search_list| {
        const fixture: *Fixture = try .create(.{ .suffix = "found" }, .{ .use_search_list = use_search_list });
        defer fixture.destroy();
        fixture.config().search = &suffixes;
        if (use_search_list) try fixture.expect("server", &.{answer_address}) else try fixture.expect_error("server", error.HostNotFound);
    }
}

test "decision 73: resolve has a time limit, and the next call works" {
    const fixture: *Fixture = try .create(null, .{});
    defer fixture.destroy();
    try testing.expectError(error.Timeout, fixture.resolver.resolve("server.example", short_timeout_ns));
    try fixture.start_server(.{});
    // The clock of the reactor does not change in this pause, which is longer than the limit.
    try testing.io.sleep(.fromNanoseconds(first_server_timeout_ns + short_timeout_ns), .awake);
    try testing.expectEqual(1, (try fixture.resolver.resolve("server.example", first_server_timeout_ns)).len);
}

test "decision 73: at the time limit, resolve returns the addresses that it has" {
    const fixture: *Fixture = try .create(.{ .drops_aaaa = true }, .{});
    defer fixture.destroy();
    try testing.expectEqualSlices(Address, &.{answer_address}, try fixture.resolver.resolve("server.example", first_server_timeout_ns));
}

test "decision 73: resolve skips a server whose socket cannot open, and fails when no server is left" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    // This server needs a socket with an address that this computer does not have.
    const unusable_server: cocuyo.Server = .{ .endpoint = .{ .address = Address.parse("::1").?, .port = 53 } };
    fixture.config().local_address = Address.parse("2001:db8::1").?;
    fixture.config().servers = &.{unusable_server};
    // As many calls as the reactor has buffer groups, so the last `resolve` fails if each reserves one.
    for (0..rotor.constants.buffer_groups_max) |_| try fixture.expect_error("server.example", error.NoResources);
    try testing.expectEqual(2, (try fixture.resolver.resolve("box.example", timeout_ns)).len);
    fixture.config().servers = &.{ unusable_server, fixture.servers[0] };
    try fixture.expect("server.example", &.{answer_address});
}

test "decision 73: resolve stops an engine that cannot start" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    while (fixture.reactor.reserve_buffer_group()) |_| {} else |_| {}
    try fixture.expect_error("server.example", error.NoResources);
    try testing.expect(fixture.resolver.engine_state == .stopped);
}

test "decision 73: a start that fails many times reserves the buffer groups once" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    // Space for one operation, so the engine cannot start to receive from the second server.
    const small: HostResolver.Reactor.Options = .{ .loop = .{ .operations = 1 } };
    fixture.reactor.deinit();
    try fixture.reactor.init(fixture.memory[0..HostResolver.Reactor.memory_bytes(&small)], &small);
    fixture.config().servers = &@as([server_count]cocuyo.Server, @splat(fixture.servers[0]));
    for (0..rotor.constants.buffer_groups_max) |_| try fixture.expect_error("server.example", error.NoResources);
    _ = try fixture.reactor.reserve_buffer_group();
}

/// Other work of the program, which uses the operations of the reactor for a short time.
const Timer = struct {
    completion: rotor.Completion,
    ended: bool,

    fn on_event(timer: *Timer, _: rotor.Event) void {
        timer.ended = true;
    }
};

test "decision 73: after a failed start, the next call gets its answer from the first server" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    fixture.config().servers = &@as([server_count]cocuyo.Server, @splat(fixture.servers[0]));
    // One operation is free, so the engine can start to receive from the first server only.
    var timers: [HostResolver.loop_operations - 1]Timer = undefined;
    for (&timers) |*timer| {
        timer.* = .{ .completion = .init(Timer, "completion", Timer.on_event), .ended = false };
        const operation = rotor.Completion.mark(&timer.completion, .timer(undefined, short_timeout_ns, 0));
        try testing.expectEqual(1, fixture.reactor.submit(&.{operation}, &.{}));
    }
    try fixture.expect_error("server.example", error.NoResources);
    try testing.expect(fixture.resolver.engine_state == .failed);
    for (&timers) |*timer| {
        var events: [1]rotor.Event = undefined;
        while (!timer.ended) try testing.expectEqual(0, try fixture.reactor.tick(&events, short_timeout_ns));
    }
    try testing.expect(first_server_timeout_ns < cocuyo.constants.timeout_ns_default);
    try testing.expectEqualSlices(Address, &.{answer_address}, try fixture.resolver.resolve("server.example", first_server_timeout_ns));
}

test "decision 73: with too few descriptors, resolve fails, and the next call uses every server" {
    const fixture: *Fixture = try .create(.{}, .{});
    defer fixture.destroy();
    fixture.config().servers = &@as([server_count]cocuyo.Server, @splat(fixture.servers[0]));
    const limit = try std.posix.getrlimit(.NOFILE);
    // The next descriptor that is free is the last one that the system allows.
    const next = try rotor.sync.open_datagram(.ipv4, &rotor.Address.ipv4(@import("fixtures.zig").loopback_v4, 0), .{});
    rotor.sync.close_now(next);
    try std.posix.setrlimit(.NOFILE, .{ .cur = @intCast(next + 1), .max = limit.max });
    const failed = fixture.resolver.resolve("server.example", timeout_ns);
    try std.posix.setrlimit(.NOFILE, limit);
    try testing.expectError(error.NoResources, failed);
    try fixture.expect("server.example", &.{answer_address});
    try testing.expectEqual(server_count, fixture.resolver.engine.config.servers.len);
}

test "decision 73: without settings from the program, resolve reads those of the system" {
    const fixture: *Fixture = try .create(null, .{});
    defer fixture.destroy();
    fixture.resolver.settings = null;
    try fixture.expect("192.0.2.9", &.{Address.parse("192.0.2.9").?});
    try testing.expect(fixture.resolver.settings != null);
}
