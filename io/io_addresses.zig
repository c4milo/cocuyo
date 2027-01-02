//! An `AddressLookup` on the engine (docs/design.md §19 step 14, §16 decision 72): the `A` and
//! `AAAA` lookups of a host, joined into one answer. The memory of the lookup is the caller's. The
//! engine sends its questions, and the caller hands it each result that `take` gives.
//!
//! Free functions over the engine, split out of `io.zig` so each is scored on its own.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const drive_module = @import("io_drive.zig");
const AddressLookup = cocuyo.AddressLookup;

/// Starts `lookup` on the engine's table, and sends its first questions.
pub fn start(
    self: anytype,
    lookup: *AddressLookup,
    hosts: ?*const cocuyo.Hosts,
    name: []const u8,
    family: ?cocuyo.Family,
    flags: cocuyo.AddressFlags,
    now_ns: u64,
) AddressLookup.InitError!void {
    // The same two conditions as for `start` (docs/design.md §24, the context a session starts
    // from, rule 3).
    assert(!self.closing);
    assert(self.has_context());
    try lookup.init(&self.resolver, hosts, name, family, flags);
    adopt_pair(self, lookup);
    self.drive(now_ns);
}

/// Adopts each lookup of a pair that the walk just started. The drive adopts a lookup when its handle
/// is new, and a handle can come again: a start that the table refuses frees a slot without the
/// engine, and the slot's generation has sixteen bits.
fn adopt_pair(self: anytype, lookup: *const AddressLookup) void {
    for ([_]*const @TypeOf(lookup.a){ &lookup.a, &lookup.aaaa }) |pending| {
        if (!pending.ended) drive_module.adopt(self, pending.handle.?);
    }
}

/// Hands `result` to `lookup`, and does what the walk asks for next.
pub fn advance(self: anytype, lookup: *AddressLookup, result: *const @TypeOf(self.*).Result, now_ns: u64) bool {
    // The slot of an older result is free, and another lookup can be in it.
    assert(self.last_taken != null and self.last_taken.? == result.handle);
    // The sockets are about to close, so the walk must not ask about its next candidate.
    if (self.closing) lookup.cancel();
    const ends_pair = lookup.in_flight() == 1;
    const taken = lookup.on_event(.{ .handle = result.handle, .action = switch (result.outcome) {
        .answer => |answer| .{ .done = answer },
        .failure => |failure| .{ .failed = failure },
    } });
    if (!taken) return false;
    // The walk frees the slot itself, with the other slot of its pair (§19 step 14, the walk's
    // rule 1). So the next `take` must not.
    self.last_taken = null;
    if (ends_pair) adopt_pair(self, lookup);
    self.drive(now_ns);
    return true;
}

/// Cancels what the walk has in flight.
pub fn cancel(self: anytype, lookup: *AddressLookup, now_ns: u64) void {
    lookup.cancel();
    self.drive(now_ns);
}
