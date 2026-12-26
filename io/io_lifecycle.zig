//! What a consumer does to a whole engine (docs/design.md §19 step 13): ending every lookup at
//! once, which is `ares_cancel`, and taking a new configuration, which is `ares_reinit`. Free
//! functions over the engine, split out of `io.zig` so each is scored on its own.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const core = @import("core");
const cache = @import("cache");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const drive_module = @import("io_drive.zig");
const tcp = @import("io_tcp.zig");
const send_module = @import("io_send.zig");
const request_module = @import("io_request.zig");
const request_tend = @import("io_request_connection_tend.zig");
const channel_module = @import("io_channel.zig");
const channel_link = @import("io_channel_link.zig");

/// The table holds 1 to `lookup_slots_max` lookups, which `Resolver.init` asserts. An engine of any
/// other count does not compile, and the error names the bound (docs/design.md §19 step 13, §17
/// question 43).
pub fn check_lookups(comptime lookups: u16) void {
    if (lookups > 0 and lookups <= core.limits.lookup_slots_max) return;
    @compileError(std.fmt.comptimePrint(
        "an engine holds 1 to {d} lookups, lookup_slots_max, and these Options name {d}",
        .{ core.limits.lookup_slots_max, lookups },
    ));
}

/// Settles every lookup as cancelled, which is `ares_cancel`. Each failure comes through
/// `take` like any other, so the caller learns of all of them.
pub fn cancel_all(self: anytype, now_ns: u64) void {
    cancel_every(self);
    drive_module.drive(self, now_ns);
}

/// Cancels every lookup in the table. One that has ended keeps its end (`Resolver.cancel`).
pub fn cancel_every(self: anytype) void {
    for (self.slots[0..], 0..) |*slot, index| {
        if (slot.occupied) self.resolver.cancel(self.handles[index]);
    }
}

/// What `init` and `reinit` require of the cache memory they are handed: none, or a buffer
/// `Cache.init` takes. A caller that reads a count of answers at run time refuses a bad one
/// itself, with `cocuyo.Cache.entries_valid`, and sizes its buffer with `cocuyo.Cache.bytes_for`.
/// So a buffer of another length is a programmer error (docs/design.md §18, Sizing the memory;
/// §16 decision 69).
pub fn assert_cache_memory(cache_memory: ?[]u8) void {
    const memory = cache_memory orelse return;
    assert(cache.memory_valid(memory.len));
}

/// What `init` and `reinit` check first, before they change anything: the payload size the
/// configuration advertises fits a buffer of the datagram group. A longer datagram arrives cut,
/// so the engine cannot receive a larger size (docs/design.md §19 step 13, the datagram's rule 7;
/// §16 decision 44).
pub fn check_payload(config: *const cocuyo.Config) error{UdpPayloadTooLarge}!void {
    assert(config.udp_payload_bytes >= core.limits.udp_payload_bytes_min);
    // "The requestor SHOULD place a value in this field that it can actually receive" (RFC 6891
    // §6.2.3).
    if (config.udp_payload_bytes > limits.udp_payload_bytes_max) return error.UdpPayloadTooLarge;
}

/// A new table over the engine's slots, and under it a new cache over `cache_memory`, which is
/// what `init` starts with and what `reinit` starts again with. The cache is keyed by `seed`
/// and capped at the configuration's `cache_ttl_seconds_max`, it keeps a first failure for the
/// configuration's `cache_failure_seconds_min` (§16 decision 60), and it starts empty, since
/// `Cache.init` writes every slot and key. Handed no memory, the table gets no `Memory`: the
/// engine has no cache, and every lookup goes to its servers (docs/design.md §19 step 13, the
/// cache's memory; §20). A send the old table made keeps its buffer until its final event, which
/// then speaks for nobody (the stream's rules 6 and 7).
pub fn reset_tables(self: anytype, config: *const cocuyo.Config, cache_memory: ?[]u8, seed: u64) void {
    // `check_payload` refused a larger size before the call changed anything (rule 7).
    assert(config.udp_payload_bytes <= limits.udp_payload_bytes_max);
    self.resolver = cocuyo.Resolver.init(&self.slots, &self.keys, config, seed);
    // The table copied `config`. The engine reads that copy from here on, and keeps no pointer
    // to the caller's (c4milo/cocuyo#65).
    self.config = &self.resolver.config;
    self.cache = null;
    if (cache_memory) |memory| {
        self.cache = cocuyo.Cache.init(memory, seed, config.cache_ttl_seconds_max);
        self.cache.?.failure_seconds_min = config.cache_failure_seconds_min;
        self.resolver.use_memory(cocuyo.remembered_by(&self.cache.?));
    }
    // A `reinit` keeps the key store (docs/design.md §17 question 98).
    if (self.trust) |key_store| self.resolver.use_trust(cocuyo.validated_by(key_store));
    send_module.forget_all(self);
    self.reported = @splat(false);
    self.results = .{};
    self.last_taken = null;
}

/// A new configuration, which is `ares_reinit`: the cache is emptied because its answers
/// came from servers that may be gone, the streams are closed, and the sockets are opened
/// again on the new servers. The table is built again, so every server's latency samples
/// start over, and each waits `Config.timeout_ns` until it has 3 (docs/design.md §5), and a
/// server marked as one that lowercases the name is asked with DNS-0x20 again (§7).
///
/// The cache is built again over `cache_memory`, with the new seed and the new configuration's
/// cap: the memory the engine holds, which comes back empty; other memory, of another size if
/// the caller likes, after which the engine never touches the old; or none, which turns the
/// cache off until a later `reinit` hands some over (§19 step 13, the cache's memory).
///
/// A `reinit` that fails at its sockets has done all of that but open them. The engine holds the
/// new configuration and a cache over the memory this call handed it, which stays the engine's
/// until a later `reinit` or `close` returns: a caller that got memory for this call must not
/// free it on that error. The memory the engine held before is the caller's then (rule 5).
///
/// A configuration whose `udp_payload_bytes` passes `limits.udp_payload_bytes_max` is refused
/// with `UdpPayloadTooLarge` before anything changes. The engine keeps its configuration, its
/// tables, its cache over the memory it held, its sockets and its connections. The memory this
/// call handed it is the caller's again (the datagram's rule 7).
///
/// The engine must be idle: a lookup in flight was started against servers that are
/// going away, and its handle would name a slot the new table has never learned of. A
/// caller with lookups in flight calls `cancel_all` and takes their failures first, which
/// is what tells it what it lost.
///
/// `seed` must be a new draw from a CSPRNG, never the seed of `init` or of an earlier
/// `reinit`. The table and its client cookies are drawn from it again, so the same seed
/// sends the same fresh client cookies again, which RFC 9018 §3 and §8.1 forbid; a caller
/// whose address changed calls `reinit` for exactly that (docs/design.md §19 step 10).
///
/// The contexts of DoT, DoQ and DoH stay as they are: `reinit` neither reads nor writes one. A
/// context set before it still counts after it, and its stream goes on from where it was. One
/// never set is still missing, so a configuration that speaks another transport needs that
/// transport's `use_` call before its next lookup (§24, the context a session starts from,
/// rule 5; §16 decision 39).
pub fn reinit(
    self: anytype,
    config: *const cocuyo.Config,
    cache_memory: ?[]u8,
    seed: u64,
    now_ns: u64,
) @import("io.zig").InitError!void {
    config.assert_valid();
    @TypeOf(self.*).assert_tls(config);
    assert_cache_memory(cache_memory);
    assert(self.resolver.in_flight() == 0);
    // A lookup in flight is the only one that waits for a connection slot (the stream's rule 12).
    assert(self.tcp_waiters == 0);
    _ = now_ns;
    try check_payload(config);
    tcp.cancel_all(self);
    tcp.close_all(self);
    self.tcp_connection = @splat(null);
    self.kept.forget();
    request_tend.cancel_all(self);
    request_tend.close_all(self);
    channel_link.cancel_all(self);
    channel_link.close_all(self);
    channel_module.forget_all(self);
    request_module.forget_all(self);
    self.sockets.cancel(self.loop);
    self.sockets.close();
    // A ticket was a server's of the old configuration (docs/design.md §21, TLS rule 8, and §24,
    // request rule 10).
    self.tls_tickets = @splat(null);
    self.quic.tickets = @splat(null);
    reset_tables(self, config, cache_memory, seed);
    try self.sockets.open(self, seed);
}
