//! `HostResolver` (docs/design.md §16 decision 73): resolves a host name to its addresses.
//! It reads the settings of the system, runs an engine on the program's rotor reactor, and waits for
//! the answers.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const core = @import("core");
const cocuyo_system = @import("cocuyo_system");
const rotor = @import("rotor");
const io_module = @import("io.zig");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const Sockets = @import("io_udp.zig").Sockets;

const Io = std.Io;

pub const HostResolver = struct {
    io: Io,
    reactor: *Reactor,
    options: Options,
    storage: cocuyo_system.Storage,
    /// Null until the first `resolve` reads them, unless `Options.settings` has them.
    settings: ?cocuyo_system.Settings,
    /// The servers of `settings` that the engine uses.
    servers: [cocuyo.limits.servers_max]cocuyo.Server,
    engine: Engine,
    engine_state: EngineState,
    results: rotor.Task,
    lookup: cocuyo.AddressLookup,

    pub const Reactor = rotor.Reactor(rotor.Loop);

    const Engine = io_module.Resolver(.{ .lookups = constants.address_lookup_slots, .reactor = .attached, .group_buffers = constants.host_group_buffers });

    /// `failed`: the engine could not open its sockets or start to receive, but it has its buffer groups.
    const EngineState = enum { stopped, failed, running };

    /// The number of operations to add to the reactor's `Loop.Options.operations`.
    pub const loop_operations = Engine.loop_operations;

    pub const Options = struct {
        /// The settings to use in place of those of the system. Each server must use plain
        /// DNS: an assertion stops the program for a server with TLS, QUIC or HTTPS. The slices must be
        /// valid until `deinit`.
        settings: ?cocuyo_system.Settings = null,
        /// The environment that contains `RES_OPTIONS` and `LOCALDOMAIN`. If it is null, `resolve`
        /// ignores both. Use null in a program that has more rights than the user who started it.
        environment: ?*const std.process.Environ.Map = null,
        /// If false, `resolve` queries only the name as written, without the search list.
        use_search_list: bool = true,
    };

    pub const Error = error{
        /// The name is empty, or breaks a rule of RFC 1035, such as a label of more than 63 octets.
        InvalidName,
        /// The name does not exist, or it has no address.
        HostNotFound,
        /// No DNS server returned a usable answer.
        ServersFailed,
        /// The time limit passed, and no address had arrived.
        Timeout,
        /// The system could not provide a socket, memory for the reactor or random octets, or the
        /// `udp_payload_bytes` of `Options.settings` is too large.
        NoResources,
    } || cocuyo_system.Error;

    /// Opens no file and no socket. `reactor` must outlive the resolver. The resolver must not move
    /// after this call. Its size is about 500 KiB, so keep it off a small stack.
    ///
    /// Use one resolver for the life of the reactor. Each resolver that starts its engine
    /// reserves two of the 16 buffer groups of the reactor. rotor does not free them.
    pub fn init(self: *HostResolver, io: Io, reactor: *Reactor, options: Options) void {
        self.io = io;
        self.reactor = reactor;
        self.options = options;
        self.settings = options.settings;
        self.engine_state = .stopped;
    }

    /// Returns the addresses of `name`, sorted by RFC 6724. They are valid until the next call.
    ///
    /// It reads the hosts file first, then queries DNS, unless the settings change that order. It opens
    /// no socket when `name` is an IP address, or is in the hosts file and the settings read that file
    /// first. The first call reads the settings, and later calls use the same ones. If one of the A and
    /// AAAA queries fails or has no answer in time, the result has only the other family.
    ///
    /// It ticks the reactor until the lookup ends or `timeout_ns` passes. The other libraries on the
    /// reactor continue in that time. The reactor must have no operation whose event goes to the
    /// program: an assertion stops the program if one arrives. Do not call this from a task of the
    /// reactor.
    pub fn resolve(self: *HostResolver, name: []const u8, timeout_ns: u64) Error![]const cocuyo.Address {
        if (name.len == 0) return error.InvalidName;
        if (self.settings == null) {
            self.settings = try cocuyo_system.read(self.io, self.options.environment, &self.storage, .{});
        }
        if (try self.resolve_without_dns(name)) return self.addresses();
        // The clock of the reactor changes only in a tick.
        try self.tick(0);
        try self.start_engine();
        self.engine.start_address_lookup(&self.lookup, &self.settings.?.hosts, name, null, .{}, 0) catch |err| return switch (err) {
            // Each call waits for its lookup, so both slots are free.
            error.NoSlot => unreachable,
            else => error.InvalidName,
        };
        const end_ns = self.reactor.now_ns() +| timeout_ns;
        while (self.lookup.outcome() == null) {
            const now_ns = self.reactor.now_ns();
            if (now_ns >= end_ns) {
                self.cancel();
                return self.partial_addresses() orelse error.Timeout;
            }
            self.tick(end_ns - now_ns) catch |err| {
                self.cancel();
                return err;
            };
        }
        return self.addresses();
    }

    /// Closes the sockets. It ticks the reactor until the engine has stopped, so the rules of
    /// `resolve` for the events and the tasks of the reactor apply here too. It panics if
    /// `limits.host_failed_ticks_max` ticks fail, because the system can still write to the memory of
    /// the resolver.
    pub fn deinit(self: *HostResolver) void {
        self.stop_engine();
    }

    /// Looks for the addresses without DNS: in the name itself, and in the sources before DNS. Returns
    /// true when `lookup` has the final outcome.
    fn resolve_without_dns(self: *HostResolver, name: []const u8) Error!bool {
        var config = self.lookup_config();
        const dns_index = std.mem.findScalar(@TypeOf(config.lookups[0]), config.lookups, .dns);
        config.lookups = config.lookups[0 .. dns_index orelse config.lookups.len];
        // `AddressLookup` needs a table, but it starts no lookup without the source `.dns`.
        var slots: [1]cocuyo.Slot = undefined;
        var keys: [cocuyo.Resolver.keys_for(1)]cocuyo.MatchKey = undefined;
        var table: cocuyo.Resolver = .init(&slots, &keys, &config, 0);
        self.lookup.init(&table, &self.settings.?.hosts, name, null, .{}) catch return error.InvalidName;
        return dns_index == null or self.lookup.outcome().? == .answered;
    }

    /// The settings, without the search list when the program does not use it.
    fn lookup_config(self: *const HostResolver) cocuyo.Config {
        var result = self.settings.?.config;
        if (!self.options.use_search_list) result.search = &.{};
        return result;
    }

    fn start_engine(self: *HostResolver) Error!void {
        if (self.engine_state == .running) return;
        var seed: [@sizeOf(u64)]u8 = undefined;
        self.io.randomSecure(&seed) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.EntropyUnavailable => error.NoResources,
        };
        var settings = self.lookup_config();
        settings.servers = self.find_usable_servers(&settings);
        if (settings.servers.len == 0) return error.NoResources;
        self.results = .init(HostResolver, "results", on_results);
        const started = switch (self.engine_state) {
            .stopped => self.engine.init(
                .{ .loop = self.reactor.shared(), .group = .default, .results = &self.results },
                &settings,
                null,
                @bitCast(seed),
                0,
            ),
            // A second `init` would reserve two more buffer groups of the reactor.
            .failed => self.engine.reinit(&settings, null, @bitCast(seed), 0),
            .running => unreachable,
        };
        started catch |err| {
            // `UdpPayloadTooLarge` changes nothing in the engine.
            if (err == error.UdpPayloadTooLarge) return error.NoResources;
            self.engine_state = .failed;
            if (!self.engine.group.provided or !self.engine.tcp_group.provided) self.stop_engine();
            return error.NoResources;
        };
        self.engine_state = .running;
    }

    /// Returns the servers whose socket can open. If one socket cannot open, the engine does not
    /// start. An example is an IPv6 server on a computer without IPv6. All the sockets are open at the
    /// same time, as they are in the engine. Returns no server when the system has too few resources,
    /// because that can be temporary, and the next call then tries all the servers again.
    fn find_usable_servers(self: *HostResolver, settings: *const cocuyo.Config) []const cocuyo.Server {
        var descriptors: [cocuyo.limits.servers_max]rotor.Descriptor = undefined;
        var count: usize = 0;
        defer for (descriptors[0..count]) |descriptor| rotor.sync.close_now(descriptor);
        for (settings.servers) |server| {
            const family = server.endpoint.address.family;
            descriptors[count] = Sockets.open_bound(family, 0, Sockets.local_for(settings, family)) catch |err| switch (err) {
                error.DescriptorLimit, error.SystemResources => return &.{},
                else => continue,
            };
            self.servers[count] = server;
            count += 1;
        }
        return self.servers[0..count];
    }

    fn stop_engine(self: *HostResolver) void {
        if (self.engine_state == .stopped) return;
        self.engine.deinit();
        var failures: u8 = 0;
        while (!self.engine.stopped()) {
            self.tick(rotor.constants.wait_ns_max) catch {
                failures += 1;
                // The system can still write to the engine's buffers, so this must not return.
                if (failures == limits.host_failed_ticks_max) @panic("cocuyo: the reactor fails, so HostResolver cannot stop");
            };
        }
        self.engine.close();
        self.engine_state = .stopped;
    }

    fn on_results(self: *HostResolver) void {
        while (self.engine.take(0)) |result| {
            // `HostResolver` runs one address lookup at a time.
            assert(self.engine.process_address_result(&self.lookup, &result, 0));
        }
    }

    /// Cancels the lookup. Its results are available without a tick.
    fn cancel(self: *HostResolver) void {
        self.engine.cancel_address_lookup(&self.lookup, 0);
        self.on_results();
        assert(self.lookup.outcome() != null);
    }

    /// The addresses of the family that answered before the cancel, or null.
    fn partial_addresses(self: *HostResolver) ?[]const cocuyo.Address {
        const found = self.lookup.addresses[0..self.lookup.address_count];
        if (found.len == 0) return null;
        core.address_order.order(found, null);
        return found;
    }

    fn addresses(self: *const HostResolver) Error![]const cocuyo.Address {
        return switch (self.lookup.outcome().?) {
            .answered => |info| info.addresses,
            .failed => |failure| switch (failure.err) {
                error.NameNotFound, error.NoData => error.HostNotFound,
                else => error.ServersFailed,
            },
        };
    }

    fn tick(self: *HostResolver, wait_ns: u64) error{NoResources}!void {
        var events: [limits.host_tick_events_max]rotor.Event = undefined;
        const count = self.reactor.tick(&events, @min(wait_ns, rotor.constants.wait_ns_max)) catch return error.NoResources;
        assert(count == 0);
    }
};
