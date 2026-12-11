//! core: the types, the limits and the errors more than one module needs. It imports nothing,
//! which is what lets every other module reach it without reaching sideways (docs/design.md §2).
//!
//! Assertions stay on in production (CLAUDE.md non-negotiable 3), which is why the build offers
//! Debug and ReleaseSafe only: `std.debug.assert` is compiled out in ReleaseFast and ReleaseSmall,
//! and a library whose assertions vanish in the mode people ship is a library with no assertions.
const std = @import("std");

pub const constants = @import("constants.zig");

pub const limits = @import("limits.zig");
pub const mix = @import("mix.zig");
pub const Error = @import("errors.zig").Error;

const address = @import("address.zig");
pub const Family = address.Family;
pub const Address = address.Address;
pub const Endpoint = address.Endpoint;
pub const address_text = @import("address_text.zig");
pub const address_order = @import("address_order.zig");
pub const hosts = @import("hosts.zig");
pub const Hosts = hosts.Hosts;

pub const name_text = @import("name_text.zig");
pub const name_reverse = @import("name_reverse.zig");
pub const Name = @import("name.zig").Name;
/// Whether two names in wire form, or two parts of them that start at one offset, are equal
/// whatever the case of their letters. The cache compares a name to an entry that its chunks hold
/// in parts (docs/design.md §16 decision 69).
pub const wire_equal = @import("name.zig").wire_equal;
pub const Aliases = @import("aliases.zig").Aliases;
pub const canonical = @import("canonical.zig");

const question = @import("question.zig");
pub const Kind = question.Kind;
pub const Question = question.Question;

pub const Config = @import("config.zig").Config;
pub const Timestamp = @import("timestamp.zig").Timestamp;
pub const Security = @import("security.zig").Security;
pub const AuthenticatedData = @import("security.zig").AuthenticatedData;
pub const validation = @import("validation.zig");
pub const Validation = validation.Validation;
pub const Server = @import("config.zig").Server;
pub const Tls = @import("config.zig").Tls;
pub const Https = @import("config.zig").Https;
pub const Pin = @import("config.zig").Pin;
pub const Source = @import("config.zig").Source;

test {
    _ = constants;
    _ = @import("aliases.zig");
    _ = limits;
    _ = mix;
    _ = address;
    _ = address_text;
    _ = address_order;
    _ = hosts;
    _ = name_text;
    _ = name_reverse;
    _ = question;
    _ = @import("name.zig");
    _ = @import("config.zig");
    _ = @import("security.zig");
    _ = validation;
    _ = canonical;
}

test "the limits hold the relations the design states" {
    // docs/design.md §12. A limit changed without its neighbour fails here rather than in a parser.
    try std.testing.expect(limits.name_bytes_max < limits.message_bytes_max);
    try std.testing.expect(limits.label_bytes_max < limits.name_bytes_max);
    try std.testing.expect(limits.query_bytes_max < limits.udp_payload_bytes_min);
    try std.testing.expect(limits.ptr_names_max <= limits.addresses_max);
}

test "the size of every stored type is pinned" {
    // docs/design.md §9 gives the memory a caller provides. These sizes are what that table adds
    // up, so a field added to one of them shows up here as a number to re-justify rather than as a
    // slot that quietly grew.
    try std.testing.expectEqual(@as(usize, 256), @sizeOf(Name));
    try std.testing.expectEqual(@as(usize, 17), @sizeOf(Address));
    try std.testing.expectEqual(@as(usize, 20), @sizeOf(Endpoint));
    try std.testing.expectEqual(@as(usize, 260), @sizeOf(Question));
}
