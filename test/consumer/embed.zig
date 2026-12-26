//! What a consumer that runs its own loop writes (docs/design.md §24): its rotor, bound into
//! `cocuyo_rotor` by its build, and cocuyo's resolver on that loop beside an operation of its
//! own. Every event goes to the resolver's `apply` first, and to the consumer when `apply` says it
//! is not the resolver's.
//!
//! `zig build consumer-check` builds this and does not run it: what it shows is that the
//! consumer's `rotor.Loop` is the type the resolver takes. The twin's tests show the rest.
const std = @import("std");
const rotor = @import("rotor");
const cocuyo = @import("cocuyo");
const dns = @import("cocuyo_rotor");

// A consumer reads each limit at `limits`, under a name with its suffix (docs/design.md §16
// decision 56, §17 question 78). This check builds a renamed one from outside the package.
comptime {
    std.debug.assert(dns.limits.buffer_bytes_max > dns.limits.udp_payload_bytes_max);
}

const Resolver = dns.Resolver(.{
    .lookups = 2,
    .tag = dns.constants.tag_default,
    .reactor = .hosted,
    .group_buffers = dns.constants.group_buffers_default,
    .tcp_connections = dns.constants.tcp_connections_default,
    .tcp_group_buffers = dns.constants.tcp_group_buffers_default,
    .requests = null,
    .tcp_message_bytes = dns.limits.tcp_message_bytes_max,
    .tls = dns.tls.None,
    .quic = dns.quic.None,
    .doh = dns.channel.None,
});

comptime {
    // Each thing has one name: the engine counts its lookups with `in_flight`, as the table does,
    // and names its `init` errors once, as `dns.InitError` (docs/mutations.md, ON4 and ON5).
    for ([_][]const u8{ "active", "InitErrorType" }) |name| {
        if (@hasDecl(Resolver, name)) @compileError("a consumer reached the engine's " ++ name);
    }
}
/// The answers of the resolver's cache: small on purpose, as the table is.
const cache_entries = 2;

/// The consumer's own tag, which is not the resolver's, in the same high bits of `user_data`.
const own_tag: u64 = Resolver.tag + 1;
/// The consumer's own operations: one timer.
const own_operations = 1;
const loop_options: rotor.Loop.Options = .{ .operations = own_operations + Resolver.loop_operations };
const events_max = 16;
const seed = 1;
const now_ns = 1;

var loop_memory: [rotor.Loop.memory_bytes(&loop_options)]u8 align(rotor.memory_alignment) = undefined;
var resolver: Resolver = undefined;
/// The cache's memory is the consumer's, as the loop's is: the resolver is handed one buffer at
/// `init`, or `null` for no cache (docs/design.md §19 step 13, the cache's memory; §16 decision 69).
var cache_memory: [cocuyo.Cache.bytes_for(cache_entries)]u8 = undefined;

pub fn main() !void {
    var loop: rotor.Loop = undefined;
    try loop.init(&loop_memory, &loop_options);
    defer loop.deinit();

    const servers = [_]cocuyo.Server{
        .{ .endpoint = .{ .address = cocuyo.Address.from_v4(.{ 127, 0, 0, 1 }) } },
    };
    const config: cocuyo.Config = .{
        .servers = &servers,
        .search = &.{},
        .ndots = cocuyo.constants.ndots_default,
        .attempts = cocuyo.constants.attempts_default,
        .timeout_ns = cocuyo.constants.timeout_ns_default,
        .udp_payload_bytes = cocuyo.constants.udp_payload_bytes_default,
        .mix_case = true,
        .rotate = false,
        .timeout_ns_max = cocuyo.constants.timeout_ns_max_default,
        .use_tcp = false,
        .ignore_truncation = false,
        .recursion_desired = true,
        .check_response = true,
        .primary = false,
        .authenticated_data = .ignored,
        .lookups = &.{ .file, .dns },
        .failover_retry_chance = cocuyo.constants.failover_retry_chance_default,
        .local_address = null,
        .socket_receive_bytes = 0,
        .socket_send_bytes = 0,
        .udp_queries_per_port = 0,
        .failover_retry_delay_ns = cocuyo.constants.failover_retry_delay_ns_default,
        .cache_ttl_seconds_max = cocuyo.constants.cache_ttl_seconds_max_default,
        .cache_failure_seconds_min = cocuyo.constants.cache_failure_seconds_min_default,
    };
    // The resolver borrows the consumer's loop; it never makes one.
    try resolver.init(&loop, &config, &cache_memory, seed, now_ns);
    defer resolver.deinit();

    const own: rotor.Operation = .{
        .user_data = own_tag << dns.constants.tag_shift,
        .kind = .{ .timer = .{ .after_ns = 1 } },
    };
    var handles: [1]rotor.Handle = undefined;
    _ = loop.submit(&.{own}, &handles);
    _ = try resolver.start(&try cocuyo.Question.parse("example.com.", .a), now_ns);

    var events: [events_max]rotor.Event = undefined;
    const count = try loop.tick(&events, 0);
    var mine: usize = 0;
    for (events[0..count]) |event| {
        if (resolver.apply(event, now_ns)) continue;
        mine += 1;
    }
    resolver.drive(now_ns);
    // A consumer copies an answer's addresses out before the next `take` frees its slot, into a
    // buffer the most one answer hands out sizes (docs/design.md §20).
    var copied: [cocuyo.limits.addresses_max]cocuyo.Address = undefined;
    var copied_count: usize = 0;
    if (resolver.take(now_ns)) |result| {
        std.debug.print("{any}\n", .{result.handle});
        if (result.outcome == .answer) {
            const addresses = result.outcome.answer.addresses;
            @memcpy(copied[0..addresses.len], addresses);
            copied_count = addresses.len;
        }
    }
    std.debug.print("{d} addresses copied\n", .{copied_count});
    std.debug.print("{d} of {d} events were the consumer's own\n", .{ mine, count });
}
