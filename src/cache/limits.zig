//! The limits the cache holds (docs/design.md §16 decision 56, §18).
const std = @import("std");
const core = @import("core");
const constants = @import("constants.zig");

/// The most slots one cache may hold. A slot is named by a `u16` in the insertion-order chain and
/// in the key index, with space left for the sentinels, and nobody has asked for more.
pub const slots_max: usize = 16384;

/// The key index holds at least this many entries per slot, so a bounded probe stays short.
pub const keys_per_slot_min: usize = 2;

/// The longest chain a `get` walks before calling it a miss and a `put` before refusing. A peer
/// that chooses the names a process resolves cannot choose where they land, because the hash is
/// keyed by the caller's seed; this bound is what makes a run of collisions cost a miss and never
/// a walk.
pub const probe_max: usize = 16;

/// The least time `Cache.failure_seconds_min` may keep a resolution failure: "Resolvers MUST
/// cache resolution failures for at least 1 second" (RFC 9520 §3.2, docs/design.md §16
/// decision 60). It is `core`'s limit, since `Config.cache_failure_seconds_min` is held to it too.
pub const failure_seconds_least = core.limits.cache_failure_seconds_least;

/// The longest time the cache keeps a resolution failure, which the backoff stops at, and the
/// most `Cache.failure_seconds_min` may be: "resolution failures MUST NOT be cached for longer
/// than 5 minutes" (RFC 9520 §3.2, docs/design.md §16 decision 60). It is `core`'s limit.
pub const failure_seconds_max = core.limits.cache_failure_seconds_max;

/// The most steps one walk of the hand takes, for one put: one pass over every entry clears every
/// visited bit, and the next pass evicts each entry it meets. The entry a put replaces in place is
/// passed over, once a pass. When the next pass ends, every entry but that one is gone, and the
/// put has its space, since the pool holds `chunks_per_entry_max` at least (§16 decision 69).
pub fn sweep_steps_max(slot_count: usize) usize {
    return slot_count * 2;
}

/// The longest entry the cache's format writes: a key name of `name_bytes_max` octets, the
/// answers of the largest storage, which are `records_kept_max` records in `rdata_bytes_max`
/// octets, and a chain of `cname_hops_max` links in `chain_bytes_max` octets. Each part adds the
/// octets that say its lengths and counts. `cache_encode.zig` computes it from the types, and a
/// test there writes such an entry to its last octet (docs/design.md §16 decision 69).
pub const entry_bytes_max: usize = @import("cache_encode.zig").longest_bytes();

/// The most chunks one entry takes: `entry_bytes_max` in chunks of `chunk_data_bytes`, rounded
/// up. `Cache.bytes_for` gives a cache this many at least, so the longest entry always fits.
pub const chunks_per_entry_max: usize = (entry_bytes_max + constants.chunk_data_bytes - 1) / constants.chunk_data_bytes;

// A constant with no type is a `comptime_int`, which takes the type of a narrow runtime value it
// meets in a sum. The lint rule reads the shape of each value, and this reads the type, so an
// alias or a call that gives a `comptime_int` is caught here (docs/design.md §16 decision 40).
test "each integer constant here has a type" {
    inline for (@typeInfo(@This()).@"struct".decls) |declaration| {
        const untyped = @TypeOf(@field(@This(), declaration.name)) == comptime_int;
        try std.testing.expectEqualStrings("", if (untyped) declaration.name else "");
    }
}
