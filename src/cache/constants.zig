//! The constants of the cache that are no limit: the place of the hash's fields, a unit and a
//! default (docs/design.md §18). The limits the cache holds are in `limits.zig` (§16 decision 56).
const std = @import("std");
const limits = @import("limits.zig");
const core = @import("core");

/// The TTL cap when the caller sets none: an hour, which is c-ares's default (§18), so a consumer
/// replacing it sees the same ceiling. RFC 8767 §4 asks for a cap and recommends seven days at
/// most, so an hour is inside it. It is `core`'s constant, under the name it has had here, since
/// `Config.cache_ttl_seconds_max` defaults to the same number (docs/design.md §16 decision 37).
pub const ttl_seconds_max_default = core.constants.cache_ttl_seconds_max_default;

/// The time the first resolution failure of a name is kept when the caller sets none:
/// `Cache.failure_seconds_min`. RFC 9520 §3.2 gives 5 seconds as its example of the initial time,
/// inside its bounds of 1 second and 5 minutes. It is `core`'s constant, since
/// `Config.cache_failure_seconds_min` defaults to the same number (docs/design.md §16 decision 60).
pub const failure_seconds_min_default = core.constants.cache_failure_seconds_min_default;

/// Where the type and the flag sit in the word the hash starts from: the flag's one bit at 40,
/// the type's sixteen at 48, so the two never overlap whatever the seed.
pub const hash_absolute_shift: u6 = 40;
pub const hash_kind_shift: u6 = 48;

/// Nanoseconds in a second, spelled out because nothing under `src/` may name `std.time`
/// (CLAUDE.md non-negotiable 4).
pub const ns_per_s: u64 = 1_000_000_000;

/// The octets of one chunk of the pool: a link of four octets to the next chunk of its entry,
/// and the rest data. Sixty octets of data hold an answer of the trace of `bench/cache_trace.zig`,
/// a name and one address, in one chunk (docs/design.md §16 decision 69).
pub const chunk_bytes: usize = 64;

/// The octets of data in a chunk: what is left after the link.
pub const chunk_data_bytes: usize = chunk_bytes - @sizeOf(u32);

/// The chunks `Cache.bytes_for` gives each answer: 240 octets of data. Two hold an answer of a
/// few addresses through one CNAME, and the other two leave space for an HTTPS or a TXT answer of
/// a few hundred octets. Estimated from the format, not measured on traffic (§16 decision 69).
pub const chunks_per_entry_default: usize = 4;

/// The alignment `Cache.init` gives each part of the caller's buffer: a header and a key each
/// hold a `u64`, and no part needs more.
pub const memory_alignment: usize = 8;

comptime {
    if (limits.slots_max * limits.keys_per_slot_min > 1 << 16) @compileError("the key index cannot be indexed by a u16");
    if (limits.slots_max >= 0xfffe) @compileError("a slot index would collide with a sentinel");
    if (failure_seconds_min_default < limits.failure_seconds_least) @compileError("the default failure time is under RFC 9520's least");
    if (failure_seconds_min_default > limits.failure_seconds_max) @compileError("the default failure time is over RFC 9520's most");
    if (limits.probe_max < 2) @compileError("a probe of one entry is a hash lookup with no chain");
}

// A constant with no type is a `comptime_int`, which takes the type of a narrow runtime value it
// meets in a sum. The lint rule reads the shape of each value, and this reads the type, so an
// alias or a call that gives a `comptime_int` is caught here (docs/design.md §16 decision 40).
test "each integer constant here has a type" {
    inline for (@typeInfo(@This()).@"struct".decls) |declaration| {
        const untyped = @TypeOf(@field(@This(), declaration.name)) == comptime_int;
        try std.testing.expectEqualStrings("", if (untyped) declaration.name else "");
    }
}
