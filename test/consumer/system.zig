//! What a consumer writes to read the DNS settings of its system: `cocuyo` and `cocuyo_system`, and
//! nothing to bind (docs/design.md §16 decision 71). `zig build consumer-check` builds it.
const std = @import("std");
const cocuyo = @import("cocuyo");
const cocuyo_system = @import("cocuyo_system");

pub fn main(init: std.process.Init) !void {
    const storage = try init.arena.allocator().create(cocuyo_system.Storage);
    const settings = try cocuyo_system.read(init.io, init.environ_map, storage, .{});
    // The types are the library's own, so the table takes them as they are.
    const config: cocuyo.Config = settings.config;
    const hosts: cocuyo.Hosts = settings.hosts;
    std.debug.print("{d} servers and {d} hosts entries\n", .{ config.servers.len, hosts.entries.len });
}
