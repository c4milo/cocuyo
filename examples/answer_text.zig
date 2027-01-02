//! What the engine examples share: a question read from its text, and an answer written out one
//! record to a line, which is what the live and interop checks read.
//!
//! A question is `name` or `name/TYPE`, the type spelled as `cocuyo.Kind` spells it, in either
//! case: `example.com/MX`, or by its number in RFC 3597 §5's generic form: `example.com/TYPE65280`.
//! A name alone asks for A. An answer prints as
//!
//!     <name> <TYPE> <fields> (ttl <seconds>)
//!
//! for each address and each record kept, and `<name> canonical <target>` for the end of a CNAME
//! chain. A record kept as rdata prints through `cocuyo.rdata`'s view of its type. A type
//! this file has no view for prints in RFC 3597 §5's generic form, `\# <length> <hex>`. A failure
//! prints as `<name>: <error>`, with `(<cause> from server <index>)` after it when a server failed
//! the lookup.
const std = @import("std");
const cocuyo = @import("cocuyo");
const rdata = cocuyo.rdata;

/// The longest type name a question may spell: `naptr`, and space to spare.
const type_text_bytes_max = 16;
/// RFC 3597 §5's generic type name, `TYPE` and the number in decimal, lower-cased as the type's
/// text is before it is read.
const generic_type_prefix = "type";
const decimal_base = 10;
/// SvcParamKeys the example writes by name (RFC 9460 §14.3.2): the rest as `key<number>`.
const svcb_key_alpn = 1;
const svcb_key_port = 3;
const svcb_params_max = 16;
const alpn_ids_max = 16;
const name_text_bytes_max = cocuyo.limits.name_text_bytes_max;

/// A question from `name` or `name/TYPE`.
pub fn question_of(text: []const u8) !cocuyo.Question {
    const slash = std.mem.indexOfScalar(u8, text, '/') orelse return cocuyo.Question.parse(text, .a);
    const type_text = text[slash + 1 ..];
    var lower: [type_text_bytes_max]u8 = undefined;
    if (type_text.len > lower.len) return error.UnknownType;
    const kind = kind_of(std.ascii.lowerString(&lower, type_text)) orelse return error.UnknownType;
    return cocuyo.Question.parse(text[0..slash], kind);
}

/// A type by its name, or by its number in the generic form.
fn kind_of(type_text: []const u8) ?cocuyo.Kind {
    if (std.meta.stringToEnum(cocuyo.Kind, type_text)) |named| return named;
    if (!std.mem.startsWith(u8, type_text, generic_type_prefix)) return null;
    const code = std.fmt.parseInt(u16, type_text[generic_type_prefix.len..], decimal_base) catch return null;
    return cocuyo.Kind.of(code);
}

/// A failure as one line: `<name>: <error>`, and the cause in parentheses when a server failed the
/// lookup, with the index of that server in the configuration. The cause is the rcode as
/// `cocuyo.Rcode` names it, or the reason as `cocuyo.Reason` names it (docs/design.md §5, The
/// cause of a failure). So a certificate refused over DoT prints `example.com: AllServersFailed
/// (handshake from server 0)`, and silence `example.com: Timeout`.
pub fn report_failure(label: []const u8, failure: *const cocuyo.Failure) void {
    // A line of its own for each, so the failure's own line reads as it did before Stage A.
    defer if (failure.extended_error) |code| std.debug.print("{s}: extended error {d}\n", .{ label, code });
    defer if (failure.security != .unchecked) std.debug.print("{s}: {t}\n", .{ label, failure.security });
    const cause = failure.cause orelse return std.debug.print("{s}: {t}\n", .{ label, failure.err });
    std.debug.print("{s}: {t} ({s} from server {d})\n", .{ label, failure.err, cause_text(cause), cause.server_index });
}

/// What a cause's server gave: the rcode's name, or the reason's.
pub fn cause_text(cause: cocuyo.Cause) []const u8 {
    return switch (cause.what) {
        .rcode => |rcode| @tagName(rcode),
        .reason => |reason| @tagName(reason),
        // A validating lookup's: a bogus message, or a walk for its keys (docs/design.md §25).
        .bogus => "bogus",
        .keys => "keys",
    };
}

/// Writes every address, name and record the answer holds, under `label`. Fails when a record
/// kept is one its type's view refuses, which the lookup should never have kept.
pub fn report(label: []const u8, answer: *const cocuyo.Answer) !void {
    var text: [name_text_bytes_max]u8 = undefined;
    // The servers said they validated it, over a channel the configuration relies on (docs/design.md
    // §25, Stage A), or cocuyo proved it secure or insecure (Stage B).
    if (answer.security != .unchecked) std.debug.print("{s}: {t}\n", .{ label, answer.security });
    if (answer.canonical_name) |canonical| {
        std.debug.print("{s} canonical {s}\n", .{ label, text[0..canonical.write_text(&text)] });
    }
    for (answer.addresses) |address| address_line(label, &address, answer.ttl_seconds);
    for (answer.names) |name| {
        std.debug.print("{s} PTR {s} (ttl {d})\n", .{ label, text[0..name.write_text(&text)], answer.ttl_seconds });
    }
    const records = answer.records orelse return;
    for (0..answer.record_count) |index| try record_line(label, records.at(index));
}

/// An IPv4 address in dotted decimal, and an IPv6 one as eight groups of hexadecimal, none left
/// out. A null `ttl_seconds` prints no TTL.
pub fn address_line(label: []const u8, address: *const cocuyo.Address, ttl_seconds: ?u32) void {
    const octets = address.slice();
    if (address.family == .ipv4) {
        std.debug.print("{s} A {d}.{d}.{d}.{d}", .{ label, octets[0], octets[1], octets[2], octets[3] });
    } else {
        std.debug.print("{s} AAAA ", .{label});
        for (0..octets.len / 2) |group| {
            const value = std.mem.readInt(u16, octets[group * 2 ..][0..2], .big);
            std.debug.print("{s}{x}", .{ if (group == 0) "" else ":", value });
        }
    }
    if (ttl_seconds) |seconds| std.debug.print(" (ttl {d})", .{seconds});
    std.debug.print("\n", .{});
}

fn record_line(label: []const u8, kept: cocuyo.Kept) !void {
    var type_text: [type_text_bytes_max]u8 = undefined;
    const kind = cocuyo.Kind.from_code(kept.kind_code);
    const type_name = if (kind) |named| std.ascii.upperString(&type_text, @tagName(named)) else try std.fmt.bufPrint(&type_text, "TYPE{d}", .{kept.kind_code});
    std.debug.print("{s} {s} ", .{ label, type_name });
    try fields(kind, kept.rdata);
    std.debug.print(" (ttl {d})\n", .{kept.ttl_seconds});
}

fn fields(kind: ?cocuyo.Kind, octets: []const u8) !void {
    const named = kind orelse return generic_fields(octets);
    switch (named) {
        .mx => try mx_fields(octets),
        .txt => try txt_fields(octets),
        .svcb, .https => try svcb_fields(octets),
        .srv => try srv_fields(octets),
        .ns, .cname, .ptr => try name_field(try rdata.name.whole(octets)),
        else => generic_fields(octets),
    }
}

fn name_field(name: cocuyo.Name) !void {
    var text: [name_text_bytes_max]u8 = undefined;
    std.debug.print("{s}", .{text[0..name.write_text(&text)]});
}

fn mx_fields(octets: []const u8) !void {
    const mx = try rdata.Mx.parse(octets);
    std.debug.print("{d} ", .{mx.preference});
    try name_field(mx.exchange);
}

fn srv_fields(octets: []const u8) !void {
    const srv = try rdata.Srv.parse(octets);
    std.debug.print("{d} {d} {d} ", .{ srv.priority, srv.weight, srv.port });
    try name_field(srv.target);
}

/// Each character-string quoted, a space between two (RFC 1035 §5.1).
fn txt_fields(octets: []const u8) !void {
    var strings = try rdata.Txt.strings(octets);
    for (0..octets.len) |index| {
        const string = try strings.next() orelse return;
        std.debug.print("{s}\"{s}\"", .{ if (index == 0) "" else " ", string });
    }
}

/// The priority and the target, then each SvcParam: `alpn` and `port` with their values, as RFC
/// 9460 §7.1 and §7.2 write them, and any other key as `key<number>` alone.
fn svcb_fields(octets: []const u8) !void {
    const svcb = try rdata.Svcb.parse(octets);
    std.debug.print("{d} ", .{svcb.priority});
    try name_field(svcb.target);
    var params = svcb.params();
    for (0..svcb_params_max) |_| {
        const param = try params.next() orelse return;
        switch (param.key) {
            svcb_key_alpn => try alpn_value(param.value),
            svcb_key_port => std.debug.print(" port={d}", .{std.mem.readInt(u16, param.value[0..2], .big)}),
            else => std.debug.print(" key{d}", .{param.key}),
        }
    }
}

/// An alpn value's protocol ids, commas between them (RFC 9460 §7.1.1).
fn alpn_value(value: []const u8) !void {
    std.debug.print(" alpn=", .{});
    var at: usize = 0;
    for (0..alpn_ids_max) |index| {
        if (at == value.len) return;
        const id = try rdata.string.read(value, at);
        std.debug.print("{s}{s}", .{ if (index == 0) "" else ",", id.bytes });
        at = id.end;
    }
}

/// `\# <length> <hex>` (RFC 3597 §5).
fn generic_fields(octets: []const u8) void {
    std.debug.print("\\# {d} ", .{octets.len});
    for (octets) |octet| std.debug.print("{x:0>2}", .{octet});
}

// Tests.

const testing = std.testing;

test "a name asks for A, and a name with a type asks for that type, spelled in either case" {
    try testing.expectEqual(cocuyo.Kind.a, (try question_of("example.com")).kind);
    try testing.expectEqual(cocuyo.Kind.mx, (try question_of("example.com/MX")).kind);
    try testing.expectEqual(cocuyo.Kind.https, (try question_of("example.com/https")).kind);
    const question = try question_of("example.com/AAAA");
    try testing.expect(question.name.equal(&try cocuyo.Name.parse("example.com")));
}

test "a type by its number is asked as it is, named or not" {
    try testing.expectEqual(@as(u16, 65280), (try question_of("example.com/TYPE65280")).kind.code());
    try testing.expectEqual(cocuyo.Kind.mx, (try question_of("example.com/type15")).kind);
}

test "a type spelled wrong is refused, and so is one that is never a question" {
    try testing.expectError(error.UnknownType, question_of("example.com/NOPE"));
    try testing.expectError(error.UnknownType, question_of("example.com/TYPE"));
    try testing.expectError(error.UnknownType, question_of("example.com/TYPE65536"));
    try testing.expectError(error.UnknownType, question_of("example.com/" ++ "A" ** 20));
    try testing.expectError(error.UnqueryableType, question_of("example.com/OPT"));
    try testing.expectError(error.UnqueryableType, question_of("example.com/TYPE252"));
}
