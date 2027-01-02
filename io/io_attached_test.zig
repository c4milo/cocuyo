//! An engine of the kind `.attached` on a rotor reactor, over real sockets on the loopback
//! (docs/design.md §16 decision 70). The twin has no reactor, so `zig build test-io-rotor` builds
//! the engine over rotor itself. The responder is a socket that the test reads between two ticks.
const std = @import("std");
const testing = std.testing;
const c = std.c;
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const responder = @import("responder");
const io = @import("io.zig");
const limits = @import("limits.zig");
const loopback_v4 = @import("fixtures.zig").loopback_v4;

const lookups: u16 = 32;
const Resolver = io.Resolver(.{ .lookups = lookups, .reactor = .attached });
const Reactor = rotor.Reactor(rotor.Loop);
const options: Reactor.Options = .{ .loop = .{ .operations = Resolver.loop_operations } };
/// The other work gets this many times the share of the engine, and it fills each tick.
const shares_ratio: u16 = 10;
const engine_shares: u16 = 10;
const others_count: usize = rotor.constants.tasks_per_tick_max;
const seed: u64 = 7;
const datagram_bytes: usize = 1500;
const events_max: usize = 64;
const ticks_max: usize = 20_000;
const tick_ns: u64 = 1_000_000;
const name_text_bytes: usize = 32;
const short_timeout_ns: u64 = 20_000_000;

threadlocal var memory: [Reactor.memory_bytes(&options)]u8 align(rotor.memory_alignment) = undefined;
threadlocal var program: Program = undefined;

test {
    _ = @import("io_host_test.zig");
}

/// How the count of the events that wait went down, as the other work saw it.
const Seen = struct {
    waiting: u32 = 0,
    waiting_most: u32 = 0,
    /// The most events that the engine took between two runs of the other work.
    taken_most: u32 = 0,
    /// The runs of the other work while events waited.
    runs: u32 = 0,

    fn note(seen: *Seen, waiting: u32) void {
        const taken = seen.waiting -| waiting;
        seen.waiting = waiting;
        seen.waiting_most = @max(seen.waiting_most, waiting);
        seen.taken_most = @max(seen.taken_most, taken);
        if (waiting > 0) seen.runs += 1;
    }
};

/// Other work, which is always queued.
const Other = struct {
    task: rotor.Task,
    program: *Program,

    fn on_run(other: *Other) void {
        const self = other.program;
        self.other_runs += 1;
        self.seen.note(self.resolver.attached.count);
        if (self.busy) self.reactor.schedule_in(self.other_group, &other.task) catch unreachable;
    }
};

/// A program with an engine on its reactor, a task that takes the results, and other work.
const Program = struct {
    reactor: Reactor,
    group: rotor.SchedulingGroup,
    other_group: rotor.SchedulingGroup,
    resolver: Resolver,
    cache_memory: [cocuyo.Cache.bytes_for(lookups)]u8,
    results: rotor.Task,
    others: [others_count]Other,
    servers: [1]cocuyo.Server,
    config: cocuyo.Config,
    socket: rotor.Descriptor,
    answered: usize,
    failed: usize,
    other_runs: usize,
    /// Whether the last run of `results` saw that the engine has stopped.
    saw_stopped: bool,
    /// What the other work saw of the events that wait, each time that it ran.
    seen: Seen,
    /// Whether the other work goes on.
    busy: bool,
    /// The address lookup in flight, or null.
    address_lookup: ?*cocuyo.AddressLookup,

    fn start(self: *Program, timeout_ns: u64) !void {
        self.answered = 0;
        self.failed = 0;
        self.other_runs = 0;
        self.saw_stopped = false;
        self.seen = .{};
        self.busy = true;
        self.address_lookup = null;
        self.results = .init(Program, "results", on_results);
        const local = rotor.Address.ipv4(loopback_v4, 0);
        self.socket = try rotor.sync.open_datagram(.ipv4, &local, .{});
        const bound = try rotor.sync.local_address(self.socket);
        self.servers = .{.{ .endpoint = .{ .address = .from_v4(loopback_v4), .port = bound.port } }};
        self.config = .{ .servers = &self.servers, .search = &.{}, .timeout_ns = timeout_ns, .attempts = 1 };
        try self.reactor.init(&memory, &options);
        // The first tick sets the reactor's clock.
        var events: [1]rotor.Event = undefined;
        _ = try self.reactor.tick(&events, 0);
        self.group = try self.reactor.reserve_scheduling_group(engine_shares);
        self.other_group = try self.reactor.reserve_scheduling_group(engine_shares * shares_ratio);
        for (&self.others) |*other| {
            other.* = .{ .task = .init(Other, "task", Other.on_run), .program = self };
            try self.reactor.schedule_in(self.other_group, &other.task);
        }
        try self.start_resolver();
    }

    fn start_resolver(self: *Program) !void {
        self.saw_stopped = false;
        const attached_options: io.AttachedOptions = .{ .loop = self.reactor.shared(), .group = self.group, .results = &self.results };
        try self.resolver.init(attached_options, &self.config, &self.cache_memory, seed, self.reactor.now_ns());
    }

    fn on_results(self: *Program) void {
        while (self.resolver.take(self.reactor.now_ns())) |result| {
            if (self.address_lookup) |lookup| {
                if (self.resolver.process_address_result(lookup, &result, 0)) continue;
            }
            switch (result.outcome) {
                .answer => self.answered += 1,
                .failure => self.failed += 1,
            }
        }
        self.saw_stopped = self.resolver.stopped();
    }

    /// One tick, in which no event of the engine may reach the program.
    fn tick(self: *Program) !void {
        var events: [events_max]rotor.Event = undefined;
        try testing.expectEqual(0, try self.reactor.tick(&events, tick_ns));
    }

    fn ask(self: *Program, index: usize) !void {
        var text: [name_text_bytes]u8 = undefined;
        const name = try std.fmt.bufPrint(&text, "h{d}.example.", .{index});
        // The engine reads the reactor's clock, so a clock that is ahead of it does no harm.
        _ = try self.resolver.start(&try cocuyo.Question.parse(name, .a), std.math.maxInt(u64));
    }

    fn ended(self: *const Program) usize {
        return self.answered + self.failed;
    }

    fn run_until(self: *Program, count: usize) !void {
        for (0..ticks_max) |_| {
            if (self.ended() == count) return;
            try self.tick();
            self.answer_queries();
        }
        return error.NotEnded;
    }

    fn answer_queries(self: *Program) void {
        for (0..lookups) |_| {
            var query: [datagram_bytes]u8 = undefined;
            var reply: [datagram_bytes]u8 = undefined;
            var from: c.sockaddr.storage = undefined;
            var from_len: c.socklen_t = @sizeOf(c.sockaddr.storage);
            const got = c.recvfrom(self.socket, &query, query.len, c.MSG.DONTWAIT, @ptrCast(&from), &from_len);
            if (got <= 0) return;
            const reply_len = responder.build_reply(query[0..@intCast(got)], &reply) orelse continue;
            _ = c.sendto(self.socket, &reply, reply_len, 0, @ptrCast(&from), from_len);
        }
    }

    /// Ends the engine as a program does whose reactor goes on.
    fn stop_resolver(self: *Program) !void {
        try testing.expect(!self.resolver.stopped());
        self.resolver.deinit();
        for (0..ticks_max) |_| {
            // The engine says so itself: the program does not ask in each tick.
            if (self.saw_stopped) return self.close_resolver();
            try self.tick();
        }
        return error.NotStopped;
    }

    /// Closes the engine. The reactor then holds the memory of neither group, so it takes it again.
    fn close_resolver(self: *Program) !void {
        const resolver = &self.resolver;
        resolver.close();
        try self.reactor.provide_buffers(resolver.group.id, resolver.group.ring(), 1, limits.buffer_bytes_max);
        self.reactor.release_buffers(resolver.group.id);
        try self.reactor.provide_buffers(resolver.tcp_group.id, resolver.tcp_group.ring(), 1, limits.tcp_chunk_bytes_max);
        self.reactor.release_buffers(resolver.tcp_group.id);
    }

    fn stop(self: *Program) !void {
        self.busy = false;
        try self.tick();
        try testing.expectEqual(0, self.reactor.tasks_queued());
        try testing.expectEqual(0, self.reactor.in_flight());
        self.reactor.deinit();
        rotor.sync.close_now(self.socket);
    }
};

test "decision 70: an attached engine answers beside other work, and gives the program no event" {
    try program.start(cocuyo.constants.timeout_ns_default);
    for (0..lookups - 1) |index| try program.ask(index);
    try program.run_until(lookups - 1);
    try testing.expectEqual(lookups - 1, program.answered);
    // Each reply came at once, and one run of the engine's task took a part of them.
    try testing.expect(program.seen.waiting_most > limits.attached_events_per_run_max);
    try testing.expectEqual(limits.attached_events_per_run_max, program.seen.taken_most);
    // The engine paid for each event, so the other work had its share while they waited.
    try testing.expect(program.seen.runs >= program.seen.waiting_most * shares_ratio);
    // A name in the cache is ready inside `start`, and the program's task learns of it.
    try program.ask(0);
    try testing.expectEqual(lookups - 1, program.answered);
    try program.tick();
    try testing.expectEqual(lookups, program.answered);
    try program.stop_resolver();
    // The reactor gave the memory of both groups back, so another engine starts on it.
    try program.start_resolver();
    try program.ask(0);
    try program.run_until(lookups + 1);
    try program.stop_resolver();
    try program.stop();
}

test "decision 70: an attached engine's timer runs, and a lookup with no answer fails" {
    try program.start(short_timeout_ns);
    // With no other work, each tick waits, and only the engine's timer ends the lookup.
    program.busy = false;
    try program.ask(0);
    for (0..ticks_max) |_| {
        if (program.ended() > 0) break;
        try program.tick();
    }
    try testing.expectEqual(1, program.failed);
    try program.stop_resolver();
    try program.stop();
}

test "decision 70: an attached engine stops with lookups in flight, and each one ends" {
    try program.start(cocuyo.constants.timeout_ns_default);
    for (0..lookups / 2) |index| try program.ask(index);
    try program.stop_resolver();
    try testing.expectEqual(lookups / 2, program.failed);
    try program.stop();
}

test "decision 70: an attached engine has not stopped while the reactor holds a task of it" {
    try program.start(cocuyo.constants.timeout_ns_default);
    program.resolver.deinit();
    while (!program.resolver.stopped()) try program.tick();
    for ([_]*rotor.Task{ &program.results, &program.resolver.attached.apply_task }) |task| {
        try program.reactor.schedule_in(program.group, task);
        try testing.expect(!program.resolver.stopped());
        while (program.reactor.is_scheduled(task)) try program.tick();
        try testing.expect(program.resolver.stopped());
    }
    program.resolver.closing = false;
    try testing.expect(!program.resolver.stopped());
    program.resolver.closing = true;
    try program.close_resolver();
    try program.stop();
}

test "decision 70: an init that the reactor refuses ends as any engine does" {
    try program.start(cocuyo.constants.timeout_ns_default);
    try program.stop_resolver();
    while (program.reactor.reserve_buffer_group()) |_| {} else |_| {}
    program.resolver = undefined;
    try testing.expectError(error.ReceiveFailed, program.start_resolver());
    program.resolver.deinit();
    try testing.expect(program.resolver.stopped());
    program.resolver.close();
    try program.stop();
}

test "decision 72: an address lookup works on an attached engine" {
    try program.start(cocuyo.constants.timeout_ns_default);
    var lookup: cocuyo.AddressLookup = undefined;
    program.address_lookup = &lookup;
    try program.resolver.start_address_lookup(&lookup, null, "host.example", .ipv4, .{}, 0);
    try program.ask(0);
    try program.run_until(1);
    for (0..ticks_max) |_| {
        if (lookup.outcome() != null) break;
        try program.tick();
        program.answer_queries();
    }
    try testing.expectEqual(1, lookup.outcome().?.answered.addresses.len);
    try program.stop_resolver();
    try program.stop();
}
