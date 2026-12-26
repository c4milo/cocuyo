//! The engine on a loop that other parts of the program share (docs/design.md §16 decision 70).
//! rotor's reactor gives each library a view of itself, `rotor.SharedLoop`. An engine of the kind
//! `.attached` runs on that view, and no event of the engine reaches the program.
//!
//! It holds two things on the reactor:
//! - A record for each operation in flight, which rotor calls with the operation's event. The
//!   event waits here, so a tick's own work stays short.
//! - A task, which hands the events that wait to the engine. It runs in the scheduling group that
//!   the program chose, so the group's shares say how often it runs while other work waits.
//!
//! The program has a task of its own, which the engine schedules when a result is ready.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const limits = @import("limits.zig");
const events_module = @import("io_events.zig");
const OperationId = @import("io_interface.zig").OperationId;

/// How the engine gets its events. `.hosted`: the program runs a `rotor.Loop` and hands each event to
/// `apply`. `.attached`: a rotor reactor of the program's gives them to the engine.
pub const Kind = enum { hosted, attached };

/// The loop that the engine calls.
pub fn Loop(comptime kind: Kind) type {
    return switch (kind) {
        .hosted => rotor.Loop,
        .attached => rotor.SharedLoop,
    };
}

/// What `init` takes for a loop.
pub fn InitLoop(comptime kind: Kind) type {
    return switch (kind) {
        .hosted => *rotor.Loop,
        .attached => AttachedOptions,
    };
}

/// What an engine takes to join a reactor.
pub const AttachedOptions = struct {
    /// What `Reactor.shared()` gives. The reactor's clock is the engine's: the engine reads it itself
    /// and does not use the `now_ns` of a call. That clock is 0 until the reactor's first tick, so
    /// `init` comes after one. The `monotonic_ns` of a TLS, QUIC, DoH or DNSSEC context is of the
    /// same clock.
    loop: *rotor.SharedLoop,
    /// The scheduling group that the engine's work, and `results`, run in.
    group: rotor.SchedulingGroup,
    /// The program's task, which calls `take` until it gives null. The engine schedules it when a
    /// result is ready, so it can run right after a `start`, a `cancel` or a `deinit`. It must not
    /// move until `close` returns.
    results: *rotor.Task,
};

/// Refuses `apply` on an `.attached` engine.
pub fn check_apply(comptime kind: Kind) void {
    if (kind == .attached) @compileError("cocuyo: an .attached engine takes its events itself (design §16 decision 70)");
}

/// What an engine of `kind` holds beside its loop. It has `places` operations in flight at most, and
/// receives into `buffers` buffers.
pub fn Part(comptime kind: Kind, comptime Engine: type, comptime places: u32, comptime buffers: u32) type {
    return switch (kind) {
        .hosted => Hosted(Engine),
        .attached => Attached(Engine, places, buffers),
    };
}

/// The part of an engine on a loop of its own, which holds nothing. The program ticks that loop, hands
/// over each event and calls `take`.
fn Hosted(comptime Engine: type) type {
    return struct {
        const Self = @This();

        pub fn start(_: *Self, _: *Engine, loop: *rotor.Loop) *rotor.Loop {
            return loop;
        }

        pub fn mark(_: *Self, _: OperationId, operation: rotor.Operation) rotor.Operation {
            return operation;
        }

        pub fn announce(_: *Self) void {}

        pub fn is_idle(_: *const Self) bool {
            return true;
        }

        pub fn clock(_: *const Self, now_ns: u64) u64 {
            return now_ns;
        }

        /// The loop ends with the engine, or keeps both buffer groups until it does.
        pub fn leave(_: *Self) void {}
    };
}

/// The part of an engine on a reactor.
fn Attached(comptime Engine: type, comptime places: u32, comptime buffers: u32) type {
    return struct {
        const Self = @This();
        /// Each event that waits is the end of an operation, or it holds a buffer.
        const waiting_max: u32 = places + buffers;

        comptime {
            // One buffer is one event. Rotor gives several only where a buffer can hold a datagram that
            // the kernel coalesced.
            assert(limits.buffer_bytes_max < rotor.constants.coalesced_bytes_max);
            assert(limits.attached_events_per_run_max <= rotor.constants.task_charge_max);
        }

        engine: *Engine,
        group: rotor.SchedulingGroup,
        results: *rotor.Task,
        apply_task: rotor.Task,
        /// One for each place, which holds one operation at a time.
        records: [places]Record(Self),
        /// The events that no run of the task took yet, oldest first from `first`.
        waiting: [waiting_max]rotor.Event,
        first: u32,
        count: u32,

        pub fn start(self: *Self, engine: *Engine, attached_options: AttachedOptions) *rotor.SharedLoop {
            assert(attached_options.loop.now_ns() > 0);
            self.engine = engine;
            self.group = attached_options.group;
            self.results = attached_options.results;
            self.apply_task = .init(Self, "apply_task", on_apply_task);
            for (&self.records) |*record| {
                record.* = .{ .completion = .init(Record(Self), "completion", Record(Self).on_event), .part = self, .user_data = 0 };
            }
            self.first = 0;
            self.count = 0;
            return attached_options.loop;
        }

        /// The time of each call and each event. One clock only: a lookup's time never goes back
        /// (§5), and the reactor's clock stands still while a tick runs.
        pub fn clock(self: *const Self, _: u64) u64 {
            return self.engine.loop.now_ns();
        }

        /// `operation` under the record of its place.
        pub fn mark(self: *Self, id: OperationId, operation: rotor.Operation) rotor.Operation {
            const record = &self.records[id.slot()];
            record.user_data = operation.user_data;
            return rotor.Completion.mark(&record.completion, operation);
        }

        /// A result is ready: the program's task runs, unless it is queued already.
        pub fn announce(self: *Self) void {
            schedule(self, self.results);
        }

        /// Whether the reactor holds no task of the engine's, nor the program's.
        pub fn is_idle(self: *const Self) bool {
            const loop = self.engine.loop;
            // The task is queued for as long as events wait.
            assert(self.count == 0 or loop.is_scheduled(&self.apply_task));
            return !loop.is_scheduled(&self.apply_task) and !loop.is_scheduled(self.results);
        }

        /// The reactor runs on after the engine, whose memory is the caller's to free once `close`
        /// returns. So the reactor gives the memory of both buffer groups back.
        pub fn leave(self: *Self) void {
            const engine = self.engine;
            assert(engine.stopped());
            engine.group.release(engine.loop);
            engine.tcp_group.release(engine.loop);
        }

        fn on_apply_task(self: *Self) void {
            apply_waiting(self);
        }
    };
}

/// What rotor calls with the event of one operation of `Part`. It takes the whole `user_data` of the
/// operation, so it keeps the engine's.
fn Record(comptime AttachedPart: type) type {
    return struct {
        completion: rotor.Completion,
        part: *AttachedPart,
        user_data: u64,

        fn on_event(record: *@This(), event: rotor.Event) void {
            var tagged = event;
            tagged.user_data = record.user_data;
            add(record.part, tagged);
        }
    };
}

fn schedule(self: anytype, task: *rotor.Task) void {
    const loop = self.engine.loop;
    if (loop.is_scheduled(task)) return;
    loop.schedule_in(self.group, task) catch
        @panic("cocuyo: the scheduling group of an .attached engine holds no more tasks (design §16 decision 70)");
}

/// Keeps `event` for a run of the engine's task.
fn add(self: anytype, event: rotor.Event) void {
    // An event that ends nothing and holds no buffer carries nothing, so no handler reads it.
    if (!event.is_final() and !event.flags.buffer) return;
    assert(self.count < self.waiting.len);
    self.waiting[(self.first + self.count) % self.waiting.len] = event;
    self.count += 1;
    schedule(self, &self.apply_task);
}

fn take(self: anytype) ?rotor.Event {
    if (self.count == 0) return null;
    const event = self.waiting[self.first];
    self.first = @intCast((self.first + 1) % self.waiting.len);
    self.count -= 1;
    return event;
}

/// One run of the engine's task: it hands over the events that waited longest, up to the bound, and
/// asks for another run when more wait.
fn apply_waiting(self: anytype) void {
    const engine = self.engine;
    var applied: u16 = 0;
    while (applied < limits.attached_events_per_run_max) : (applied += 1) {
        const event = take(self) orelse break;
        assert(events_module.apply(engine, event, engine.loop.now_ns()));
    }
    if (self.count > 0) schedule(self, &self.apply_task);
    // The last operation has ended, so the program's task can see that the engine has stopped.
    if (applied > 0 and engine.closing and engine.operations.in_flight() == 0) self.announce();
    // The task itself costs one unit, which pays for the first event.
    engine.loop.charge_task(applied -| 1);
}
