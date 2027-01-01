//! The limit of `cocuyo_system` (docs/design.md §16 decision 71).
const std = @import("std");

/// The most octets read from one file. It gives each of the 1,024 entries that a hosts table holds
/// a line of 128 octets, and a `resolv.conf` is much shorter. Chosen, not measured.
pub const file_bytes_max: usize = 131_072;

// A constant with no type is a `comptime_int`, which takes the type of a narrow runtime value it
// meets in a sum (docs/design.md §16 decision 40).
test "each integer constant here has a type" {
    inline for (@typeInfo(@This()).@"struct".decls) |declaration| {
        const untyped = @TypeOf(@field(@This(), declaration.name)) == comptime_int;
        try std.testing.expectEqualStrings("", if (untyped) declaration.name else "");
    }
}
