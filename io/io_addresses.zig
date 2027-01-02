//! Address lookups on the engine (docs/design.md §16 decision 72). `AddressLookup` sends an A and an
//! AAAA query and combines the answers. The caller owns the `AddressLookup`.
//!
//! Free functions over the engine, split out of `io.zig` so each is scored on its own.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const drive_module = @import("io_drive.zig");
const AddressLookup = cocuyo.AddressLookup;

/// Starts `lookup` and sends its first queries.
pub fn start(
    self: anytype,
    lookup: *AddressLookup,
    hosts: ?*const cocuyo.Hosts,
    name: []const u8,
    family: ?cocuyo.Family,
    flags: cocuyo.AddressFlags,
    now_ns: u64,
) AddressLookup.InitError!void {
    // The same two conditions as in `Resolver.start` (docs/design.md §24, the context a session starts
    // from, rule 3).
    assert(!self.closing);
    assert(self.has_context());
    try lookup.init(&self.resolver, hosts, name, family, flags);
    adopt_pair(self, lookup);
    self.drive(now_ns);
}

/// Adopts the A and AAAA lookups that `lookup` just started. `drive` adopts a lookup only when its
/// handle differs from the last one in the slot. That check can miss a new lookup here. A handle
/// has a 16-bit generation, so it repeats after 65,536 releases of the slot, and a failed start
/// releases a slot without a call to `drive`.
fn adopt_pair(self: anytype, lookup: *const AddressLookup) void {
    for ([_]*const @TypeOf(lookup.a){ &lookup.a, &lookup.aaaa }) |pending| {
        if (!pending.ended) drive_module.adopt(self, pending.handle.?);
    }
}

/// Processes `result`, and sends the next queries if `lookup` has any.
pub fn process_result(self: anytype, lookup: *AddressLookup, result: *const @TypeOf(self.*).Result, now_ns: u64) bool {
    // Only the last result is valid: `take` released the slot of the one before.
    assert(self.last_taken != null and self.last_taken.? == result.handle);
    // The sockets are closing, so `lookup` must not start new queries.
    if (self.closing) lookup.cancel();
    const ends_pair = lookup.in_flight() == 1;
    const taken = lookup.on_event(.{ .handle = result.handle, .action = switch (result.outcome) {
        .answer => |answer| .{ .done = answer },
        .failure => |failure| .{ .failed = failure },
    } });
    if (!taken) return false;
    // `lookup` releases this slot (§19 step 14, rule 1), so `take` must not release it again.
    self.last_taken = null;
    if (ends_pair) adopt_pair(self, lookup);
    self.drive(now_ns);
    return true;
}

/// Cancels the queries of `lookup`.
pub fn cancel(self: anytype, lookup: *AddressLookup, now_ns: u64) void {
    lookup.cancel();
    self.drive(now_ns);
}
