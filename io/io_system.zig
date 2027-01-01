//! `cocuyo_system`: reads the DNS settings of the system from `/etc/resolv.conf`, the hosts file
//! and the environment (docs/design.md §16 decision 71). The library parses these texts and reads no
//! file, so this module is outside `src/`. It needs no event loop.
//!
//! On macOS, the system has more settings than these files show, such as the DNS servers of a VPN.
//! This module does not read those (docs/design.md §14).
//!
//! No RFC states these formats. The sources are `resolv.conf(5)` and `hosts(5)`.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const config = @import("config");
pub const constants = @import("io_system_constants.zig");
pub const limits = @import("io_system_limits.zig");

const Environment = std.process.Environ.Map;
const Io = std.Io;

comptime {
    if (builtin.os.tag == .windows) @compileError("cocuyo_system reads /etc/resolv.conf, which Windows does not have");
}

/// The memory that `read` fills: about 250 KiB, so a program keeps it off a small stack. The
/// settings point into it, so it must stay where it is, and unchanged, while a lookup uses them.
pub const Storage = struct {
    resolv_conf: cocuyo.resolv_conf.Storage = .{},
    hosts: cocuyo.hosts.Storage = .{},
    /// The text of one file at a time. The settings do not point into it.
    file: [limits.file_bytes_max]u8 = undefined,
};

pub const Settings = struct {
    config: cocuyo.Config,
    /// For `AddressLookup` and `NameLookup`. A `Lookup` does not read it.
    hosts: cocuyo.Hosts,
};

/// The files to read. A relative path starts at the current directory.
pub const Paths = struct {
    resolv_conf: []const u8 = constants.resolv_conf_path,
    hosts: []const u8 = constants.hosts_path,
};

/// A file that does not exist is no error.
pub const Error = error{
    /// The `resolv.conf` exists, and the program could not read it, for any reason.
    ResolvConfUnreadable,
    /// The hosts file exists, and the program could not read it, for any reason.
    HostsUnreadable,
} || Io.Cancelable;

/// Reads the settings once. To see a later change, call it again, with other memory if a lookup
/// still uses the settings.
///
/// `RES_OPTIONS` and `LOCALDOMAIN` come from `environment`. Pass null to ignore them, as a program
/// must when it has more rights than the user who started it.
///
/// With no `resolv.conf`, the server is the one on this computer (`resolv.conf(5)`). With no hosts
/// file, the table is empty. `read` takes at most `limits.file_bytes_max` octets of a file, and the
/// parsers bound the lines and the entries (docs/usage.md). It ignores the rest and gives no error.
pub fn read(io: Io, environment: ?*const Environment, storage: *Storage, paths: Paths) Error!Settings {
    assert(paths.resolv_conf.len > 0);
    assert(paths.hosts.len > 0);
    const resolv_conf = read_lines(io, paths.resolv_conf, &storage.file) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Unreadable => return error.ResolvConfUnreadable,
    };
    var settings: Settings = .{ .config = config.parse(resolv_conf, &storage.resolv_conf), .hosts = .empty };
    if (environment) |variables| {
        if (variables.get(constants.res_options_variable)) |text| config.apply_options(text, &settings.config);
        if (variables.get(constants.localdomain_variable)) |text| config.apply_search(text, &storage.resolv_conf, &settings.config);
    }
    const hosts = read_lines(io, paths.hosts, &storage.file) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Unreadable => return error.HostsUnreadable,
    };
    settings.hosts = config.hosts.parse(hosts, &storage.hosts);
    assert(settings.config.servers.len > 0);
    return settings;
}

/// The text of a file, or an empty one when the file does not exist. When the file fills `buffer`,
/// its last line can be cut, and a part of a name is another name. So the text then ends at the last
/// end of a line.
fn read_lines(io: Io, path: []const u8, buffer: []u8) (error{Unreadable} || Io.Cancelable)![]const u8 {
    const text = Io.Dir.cwd().readFile(io, path, buffer) catch |err| switch (err) {
        error.FileNotFound => return "",
        error.Canceled => return error.Canceled,
        else => return error.Unreadable,
    };
    assert(text.len <= buffer.len);
    if (text.len < buffer.len) return text;
    const end = std.mem.lastIndexOfScalar(u8, text, '\n') orelse return "";
    return text[0..end];
}

// Tests.

const testing = std.testing;
const Address = cocuyo.Address;
const Name = cocuyo.Name;

const Fixture = struct {
    temporary: std.testing.TmpDir,
    environment: Environment,
    storage: *Storage,

    fn init() !Fixture {
        const storage = try testing.allocator.create(Storage);
        return .{ .temporary = testing.tmpDir(.{}), .environment = .init(testing.allocator), .storage = storage };
    }

    fn deinit(fixture: *Fixture) void {
        testing.allocator.destroy(fixture.storage);
        fixture.environment.deinit();
        fixture.temporary.cleanup();
    }

    fn write(fixture: *Fixture, path: []const u8, text: []const u8) !void {
        try fixture.temporary.dir.writeFile(testing.io, .{ .sub_path = path, .data = text });
    }

    fn read_settings(fixture: *Fixture) !Settings {
        return fixture.read_settings_with(&fixture.environment);
    }

    fn read_settings_with(fixture: *Fixture, environment: ?*const Environment) !Settings {
        const resolv_conf = try fixture.absolute("resolv.conf");
        defer testing.allocator.free(resolv_conf);
        const hosts = try fixture.absolute("hosts");
        defer testing.allocator.free(hosts);
        return read(testing.io, environment, fixture.storage, .{ .resolv_conf = resolv_conf, .hosts = hosts });
    }

    fn absolute(fixture: *Fixture, name: []const u8) ![]u8 {
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const length = try fixture.temporary.dir.realPath(testing.io, &buffer);
        return std.fs.path.join(testing.allocator, &.{ buffer[0..length], name });
    }
};

fn expect_address(expected: []const u8, hosts: *const cocuyo.Hosts, name: []const u8) !void {
    var found: [1]Address = undefined;
    try testing.expectEqual(1, hosts.find(&try Name.parse(name), null, &found));
    try testing.expectEqual(Address.parse(expected).?, found[0]);
}

test "the files of the system are the default" {
    const paths: Paths = .{};
    try testing.expectEqualStrings("/etc/resolv.conf", paths.resolv_conf);
    try testing.expectEqualStrings("/etc/hosts", paths.hosts);
}

test "the settings come from both files" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    try fixture.write("resolv.conf", "nameserver 192.0.2.53\nsearch one.example two.example\noptions ndots:3\n");
    // The last line counts also when nothing ends it.
    try fixture.write("hosts", "192.0.2.10 db.example");
    const settings = try fixture.read_settings();
    try testing.expectEqual(1, settings.config.servers.len);
    try testing.expectEqual(Address.parse("192.0.2.53").?, settings.config.servers[0].endpoint.address);
    try testing.expectEqual(2, settings.config.search.len);
    try testing.expectEqual(3, settings.config.ndots);
    try expect_address("192.0.2.10", &settings.hosts, "db.example");
}

test "with no file, the server is the one on this computer and the table is empty" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const settings = try fixture.read_settings();
    try testing.expectEqual(1, settings.config.servers.len);
    try testing.expectEqual(Address.parse("127.0.0.1").?, settings.config.servers[0].endpoint.address);
    try testing.expectEqual(0, settings.hosts.entries.len);
}

test "the environment changes the options and the search list, unless the program ignores it" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    try fixture.write("resolv.conf", "search file.example\noptions ndots:3 attempts:4\n");
    try fixture.environment.put("RES_OPTIONS", "ndots:5");
    try fixture.environment.put("LOCALDOMAIN", "variable.example");
    const changed = try fixture.read_settings();
    try testing.expectEqual(5, changed.config.ndots);
    try testing.expectEqual(4, changed.config.attempts);
    try testing.expect(changed.config.search[0].equal(&try Name.parse("variable.example")));
    const ignored = try fixture.read_settings_with(null);
    try testing.expectEqual(3, ignored.config.ndots);
    try testing.expect(ignored.config.search[0].equal(&try Name.parse("file.example")));
}

test "a file that exists and cannot be read is an error with its own name" {
    for ([_]struct { []const u8, Error }{
        .{ "resolv.conf", error.ResolvConfUnreadable },
        .{ "hosts", error.HostsUnreadable },
    }) |case| {
        var fixture: Fixture = try .init();
        defer fixture.deinit();
        // A program cannot read a directory as a file.
        try fixture.temporary.dir.createDir(testing.io, case[0], .default_dir);
        try testing.expectError(case[1], fixture.read_settings());
    }
}

test "a cancel ends the read" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    var vtable = testing.io.vtable.*;
    vtable.dirOpenFile = open_canceled;
    const io: Io = .{ .userdata = testing.io.userdata, .vtable = &vtable };
    try testing.expectError(error.Canceled, read(io, null, fixture.storage, .{}));
}

fn open_canceled(_: ?*anyopaque, _: Io.Dir, _: []const u8, _: Io.Dir.OpenFileOptions) Io.File.OpenError!Io.File {
    return error.Canceled;
}

test "a file that is too long ends at a whole line" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const first = "192.0.2.1 first.example\n";
    const last = "192.0.2.2 cut.example";
    const text = try testing.allocator.alloc(u8, limits.file_bytes_max + ".org\n".len);
    defer testing.allocator.free(text);
    // One long comment, so that the limit is inside the last name and not at its end.
    @memset(text, '#');
    @memcpy(text[0..first.len], first);
    const start = limits.file_bytes_max - last.len;
    text[start - 1] = '\n';
    @memcpy(text[start..limits.file_bytes_max], last);
    @memcpy(text[limits.file_bytes_max..], ".org\n");
    try fixture.write("hosts", text);
    const settings = try fixture.read_settings();
    try testing.expectEqual(1, settings.hosts.entries.len);
    try expect_address("192.0.2.1", &settings.hosts, "first.example");
}

test "a file with one line that is too long gives no line" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const text = try testing.allocator.alloc(u8, limits.file_bytes_max);
    defer testing.allocator.free(text);
    @memset(text, ' ');
    const entry = "192.0.2.1 cut.example";
    @memcpy(text[text.len - entry.len ..], entry);
    try fixture.write("hosts", text);
    try testing.expectEqual(0, (try fixture.read_settings()).hosts.entries.len);
}

test {
    _ = limits;
}
