//! The engine on a reactor beside other work of the program (docs/design.md §16 decision 70). The
//! program owns the reactor and ticks it. The engine takes its own events, and it schedules a task
//! of the program when a result is ready.
//!
//!     zig build example-attached-rotor -- <server address>[:<port>] <name>[/TYPE]...
//!
//! for instance `9.9.9.9 example.com example.com/MX`. The other work here is a timer that fires
//! each 10 ms while the lookups run.
const std = @import("std");
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const io = @import("io");
const answer_text = @import("answer_text.zig");
const server_text = @import("server_text.zig");

const names_max = 8;
const beat_ns = 10_000_000;
/// The events that one tick handles at most.
const events_max = 16;
/// One group for the engine and one for the program's own work, with the same share of the time.
const group_shares = 100;

const Resolver = io.Resolver(.{
    .lookups = names_max,
    .tag = io.constants.tag_default,
    .reactor = .attached,
    .group_buffers = io.constants.group_buffers_default,
    .tcp_connections = io.constants.tcp_connections_default,
    .tcp_group_buffers = io.constants.tcp_group_buffers_default,
    .requests = null,
    .tcp_message_bytes = io.limits.tcp_message_bytes_max,
    .tls = io.tls.None,
    .quic = io.quic.None,
    .doh = io.channel.None,
});
const Reactor = rotor.Reactor(rotor.Loop);
/// Space for the engine's operations and for the program's timer.
const options: Reactor.Options = .{ .loop = .{ .operations = Resolver.loop_operations + 1 } };

var memory: [Reactor.memory_bytes(&options)]u8 align(rotor.memory_alignment) = undefined;
var program: Program = undefined;

const Program = struct {
    reactor: Reactor,
    resolver: Resolver,
    results: rotor.Task,
    beat: rotor.Completion,
    /// The name that each slot of the engine looks up.
    names: [names_max][]const u8,
    waiting: usize,
    failed: bool,
    beats: usize,

    /// Results are ready. The last one frees its slot at the next `take`, so the loop runs until
    /// `take` gives null.
    fn on_results(self: *Program) void {
        while (self.resolver.take(self.reactor.now_ns())) |result| {
            self.waiting -= 1;
            const name = self.names[result.handle.index];
            switch (result.outcome) {
                .answer => |answer| answer_text.report(name, &answer) catch {
                    self.failed = true;
                },
                .failure => |failure| {
                    answer_text.report_failure(name, &failure);
                    self.failed = true;
                },
            }
        }
    }

    fn on_beat(self: *Program, _: rotor.Event) void {
        self.beats += 1;
        if (self.waiting > 0) self.start_beat();
    }

    fn start_beat(self: *Program) void {
        const timer = rotor.Completion.mark(&self.beat, .timer(undefined, beat_ns, 0));
        std.debug.assert(self.reactor.submit(&.{timer}, &.{}) == 1);
    }

    /// The reactor calls the engine and the program's task, so it hands no event back here.
    fn tick(self: *Program) !void {
        var events: [events_max]rotor.Event = undefined;
        if (try self.reactor.tick(&events, rotor.constants.wait_ns_max) != 0) return error.EventNotTaken;
    }
};

pub fn main(init: std.process.Init) !void {
    const arguments = (try init.minimal.args.toSlice(init.arena.allocator()))[1..];
    if (arguments.len < 2 or arguments.len > names_max + 1) {
        std.debug.print("usage: attached-rotor <server address>[:<port>] <name>[/TYPE]...\n", .{});
        std.process.exit(2);
    }
    const at = try server_text.place_of(arguments[0]);
    const servers = [_]cocuyo.Server{.{ .endpoint = .{ .address = at.address, .port = at.port orelse cocuyo.constants.port_dns_default } }};
    const config: cocuyo.Config = .{
        .servers = &servers,
        .search = &.{},
        .ndots = cocuyo.constants.ndots_default,
        .attempts = cocuyo.constants.attempts_default,
        .timeout_ns = cocuyo.constants.timeout_ns_default,
        .udp_payload_bytes = cocuyo.constants.udp_payload_bytes_default,
        .mix_case = true,
        .rotate = false,
        .timeout_ns_max = cocuyo.constants.timeout_ns_max_default,
        .use_tcp = false,
        .ignore_truncation = false,
        .recursion_desired = true,
        .check_response = true,
        .primary = false,
        .authenticated_data = .ignored,
        .lookups = &.{ .file, .dns },
        .failover_retry_chance = cocuyo.constants.failover_retry_chance_default,
        .local_address = null,
        .socket_receive_bytes = 0,
        .socket_send_bytes = 0,
        .udp_queries_per_port = 0,
        .failover_retry_delay_ns = cocuyo.constants.failover_retry_delay_ns_default,
        .cache_ttl_seconds_max = cocuyo.constants.cache_ttl_seconds_max_default,
        .cache_failure_seconds_min = cocuyo.constants.cache_failure_seconds_min_default,
    };
    var seed: [@sizeOf(u64)]u8 = undefined;
    try init.io.randomSecure(&seed);

    try program.reactor.init(&memory, &options);
    defer program.reactor.deinit();
    program.results = .init(Program, "results", Program.on_results);
    program.beat = .init(Program, "beat", Program.on_beat);
    program.waiting = 0;
    program.failed = false;
    program.beats = 0;
    program.start_beat();
    // The first tick sets the reactor's clock, which the engine reads.
    try program.tick();
    const attached_options: io.AttachedOptions = .{
        .loop = program.reactor.shared(),
        .group = try program.reactor.reserve_scheduling_group(group_shares),
        .results = &program.results,
    };
    try program.resolver.init(attached_options, &config, null, std.mem.readInt(u64, &seed, .little), program.reactor.now_ns());

    for (arguments[1..]) |name| {
        const handle = try program.resolver.start(&try answer_text.question_of(name), program.reactor.now_ns());
        program.names[handle.index] = name;
        program.waiting += 1;
    }
    while (program.waiting > 0) try program.tick();
    std.debug.print("the program's timer fired {d} times beside the lookups\n", .{program.beats});

    // The reactor may run on for other parts of a program, so the engine says when it has stopped.
    program.resolver.deinit();
    while (!program.resolver.stopped()) try program.tick();
    program.resolver.close();
    // The program's own timer ends too.
    while (program.reactor.in_flight() > 0) try program.tick();
    if (program.failed) std.process.exit(1);
}
