//! The twin of rotor's `Loop` (docs/design.md §19 step 13, rotor decision 10): the same
//! declarations, over a virtual clock and the network of `sim_network.zig`, so the engine runs
//! on it unchanged and every path is driven from a seed. An operation is performed the moment it
//! is submitted, its events are queued for the instant they fall due, and `tick` moves the
//! clock to the next of them when nothing is due yet.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const types = @import("sim_types.zig");
const buffers = @import("sim_buffers.zig");
const network_module = @import("sim_network.zig");
const perform = @import("sim_loop_perform.zig");
const Operation = types.Operation;
const Event = types.Event;
const Handle = types.Handle;
const EventCode = types.EventCode;

pub const InitError = error{ SystemResources, Unexpected };
pub const TickError = error{Unexpected};
pub const DrainError = error{ Timeout, Unexpected };

/// What `statistics` hands back: nothing is sampled here.
pub const Statistics = struct { sampled: u64 = 0 };

pub const Registry = struct { loops: u16 = 0 };

pub const Remote = struct {
    pub fn init(remote: *Remote, registry: *Registry, id: types.LoopId) InitError!void {
        _ = remote;
        _ = registry;
        _ = id;
    }
    pub fn deinit(remote: *Remote) void {
        _ = remote;
    }
    pub fn post(remote: *Remote, target: types.LoopId, message: types.Message) error{Unsupported}!void {
        _ = remote;
        _ = target;
        _ = message;
        return error.Unsupported;
    }
};

/// One operation in flight.
pub const Slot = struct {
    live: bool = false,
    cancelling: bool = false,
    generation: u32 = 0,
    user_data: u64 = 0,
    code: Operation.Code = .nop,
    socket: ?types.Descriptor = null,
};

/// An event waiting for its instant.
pub const Pending = struct {
    due_ns: u64,
    sequence: u32,
    slot: u32,
    final: bool,
    /// The group a delivery's buffer came from, so a withdrawn delivery gives it back.
    group: u16,
    event: Event,
};

pub const Loop = struct {
    pub const Options = struct {
        operations: u32,
        /// What rotor's io_uring backend sizes its submission ring by, defaulted there and
        /// sized by nothing here.
        entries: u16 = 0,
        id: types.LoopId = 0,
        registry: ?*Registry = null,
    };

    operations: u32,
    slots: [limits.operations_max]Slot,
    live: u32,
    next_generation: u32,
    pending: [limits.events_pending_max]Pending,
    pending_count: u32,
    sequence: u32,
    now_ns: u64,
    groups: [limits.buffer_groups_max]buffers.Group,
    /// How many group ids `reserve_buffer_group` gave, from 0 up. A reservation ends with the loop
    /// (rotor decision 29).
    reserved: u16,
    group_options: types.GroupOptions,
    /// The draws the network makes: delays, drops, chunk sizes. Seeded by `seed`.
    word: u64,
    statistics_: Statistics,
    /// Whether the caller ends every operation itself, in the order it chooses: `submit` takes
    /// an operation and performs nothing, `cancel` marks it, and `end` frees it. The replay of
    /// tools/spec_replay/ drives the engine through the orders rotor decision 5, rule 2 allows,
    /// which the network's own timing never produces.
    manual: bool,
    /// Whether `submit` refuses every operation but a timer, as a full ring refuses one: set by
    /// a caller driving the twin in manual mode.
    refuse_submissions: bool,

    /// The twin keeps its tables inside itself, so it needs none of the caller's memory; the
    /// signature is rotor's so a caller's arrays are sized the same.
    pub fn memory_bytes(options: *const Options) usize {
        assert(options.operations >= 1);
        return 0;
    }

    pub fn init(loop: *Loop, memory: []align(constants.memory_alignment) u8, options: *const Options) InitError!void {
        assert(options.operations >= 1);
        assert(options.operations <= limits.operations_max);
        assert(memory.len >= memory_bytes(options));
        loop.* = .{
            .operations = options.operations,
            .slots = @splat(.{}),
            .live = 0,
            .next_generation = constants.generation_first,
            .pending = undefined,
            .pending_count = 0,
            .sequence = 0,
            .now_ns = 0,
            .groups = @splat(buffers.Group.none),
            .reserved = 0,
            .group_options = .{},
            .word = 0,
            .statistics_ = .{},
            .manual = false,
            .refuse_submissions = false,
        };
        network_module.network.reset();
    }

    /// The seed every draw of the network comes from, and the instant the clock starts at.
    pub fn seed(loop: *Loop, value: u64) void {
        loop.word = value;
    }

    pub fn now(loop: *const Loop) u64 {
        return loop.now_ns;
    }

    pub fn network(loop: *Loop) *network_module.Network {
        _ = loop;
        return &network_module.network;
    }

    pub fn deinit(loop: *Loop) void {
        loop.assert_empty();
    }

    pub fn assert_empty(loop: *const Loop) void {
        assert(loop.live == 0);
    }

    pub fn in_flight(loop: *const Loop) u32 {
        return loop.live;
    }

    pub fn statistics(loop: *const Loop) *const Statistics {
        return &loop.statistics_;
    }

    /// Performs each operation the moment it is taken, and returns how many were taken: the
    /// slot table's space is the bound.
    pub fn submit(loop: *Loop, operations: []const Operation, handles: []Handle) u32 {
        var taken: u32 = 0;
        for (operations, 0..) |*operation, index| {
            if (loop.refuse_submissions and operation.kind != .timer) break;
            const slot_index = loop.allocate(operation) orelse break;
            if (index < handles.len) {
                handles[index] = .{ .index = slot_index, .generation = loop.slots[slot_index].generation };
            }
            if (!loop.manual) perform.perform(loop, slot_index, operation);
            taken += 1;
        }
        assert(taken <= operations.len);
        return taken;
    }

    fn allocate(loop: *Loop, operation: *const Operation) ?u32 {
        if (loop.live >= loop.operations) return null;
        for (&loop.slots, 0..) |*slot, index| {
            if (slot.live) continue;
            slot.* = .{
                .live = true,
                .generation = loop.next_generation,
                .user_data = operation.user_data,
                .code = operation.code(),
                .socket = operation.descriptor(),
            };
            loop.next_generation +%= 1;
            if (loop.next_generation == 0) loop.next_generation = constants.generation_first;
            loop.live += 1;
            return @intCast(index);
        }
        unreachable;
    }

    /// Queues an event for `slot` at `due_ns`. A final event frees the slot when delivered
    /// (rotor decision 5, rule 1).
    pub fn queue(loop: *Loop, slot: u32, event: Event, due_ns: u64, final: bool) void {
        assert(loop.slots[slot].live);
        assert(loop.pending_count < limits.events_pending_max);
        loop.pending[loop.pending_count] = .{
            .due_ns = due_ns,
            .sequence = loop.sequence,
            .slot = slot,
            .final = final,
            .group = 0,
            .event = event,
        };
        loop.pending_count += 1;
        loop.sequence +%= 1;
    }

    /// Queues a delivery into a group buffer for a receiving operation: one event of a
    /// multishot, or the final event of its receive when `last` says so.
    pub fn queue_delivery(loop: *Loop, receiver: network_module.Receiver, buffer_id: u16, len: u32, due_ns: u64, last: bool) void {
        assert(last or receiver.multishot);
        var event = Event.success(receiver.user_data, len);
        event.flags = .{ .buffer = true, .more = !last, .buffer_id = buffer_id };
        loop.queue(receiver.slot, event, due_ns, last);
        loop.pending[loop.pending_count - 1].group = receiver.group;
    }

    /// Whether the operation has ended already: a final event is queued and due, and nothing
    /// but its delivery is left. A final event due later is a timer that has not fired, or a
    /// connection still being made, and rotor cancels those at once (decision 5, rules 2 and 5).
    fn has_ended(loop: *const Loop, slot: u32) bool {
        for (loop.pending[0..loop.pending_count]) |*pending| {
            if (pending.slot == slot and pending.final and pending.due_ns <= loop.now_ns) return true;
        }
        return false;
    }

    /// Ends an operation with `Canceled`, unless it ended already (rotor decision 5, rule 2).
    pub fn cancel(loop: *Loop, handle: Handle) void {
        loop.end_now(handle, .{ .failure = .canceled });
    }

    /// How `end_now` ends an operation: with a failure's code, or with zero octets, which is how
    /// a peer's close ends a receive.
    pub const Ending = union(enum) { failure: EventCode, closed };

    /// Ends an operation now, unless it ended already, as a cancel ends it. A test ends a receive
    /// so to stand for a peer's reset or close, since the twin's own connections never end so. The
    /// final event is the operation's own.
    pub fn end_now(loop: *Loop, handle: Handle, ending: Ending) void {
        if (handle.is_none()) return;
        const slot = &loop.slots[handle.index];
        if (!slot.live or slot.generation != handle.generation or slot.cancelling) return;
        if (loop.has_ended(handle.index)) return;
        slot.cancelling = true;
        if (loop.manual) return;
        perform.withdraw(loop, handle.index);
        const event = switch (ending) {
            .failure => |code| Event.failure(slot.user_data, code),
            .closed => Event.success(slot.user_data, 0),
        };
        loop.queue(handle.index, event, loop.now_ns, true);
    }

    /// Ends an operation now as `end_now` does, and hands back its final event at once, ahead of
    /// each other event due now. A test delivers a peer's reset so, before the end of a send that
    /// the same instant holds. Null when the operation ended already.
    pub fn end_first(loop: *Loop, handle: Handle, ending: Ending) ?Event {
        assert(!loop.manual);
        const count = loop.pending_count;
        loop.end_now(handle, ending);
        if (loop.pending_count == count) return null;
        assert(loop.pending[loop.pending_count - 1].slot == handle.index);
        return loop.take_pending(loop.pending_count - 1);
    }

    /// Frees an operation the caller ended, in manual mode: what delivering its final event does
    /// otherwise (rotor decision 5, rule 1).
    pub fn end(loop: *Loop, slot_index: u32) void {
        assert(loop.manual);
        const slot = &loop.slots[slot_index];
        assert(slot.live);
        slot.* = .{};
        loop.live -= 1;
    }

    pub fn cancel_all(loop: *Loop) void {
        for (&loop.slots, 0..) |*slot, index| {
            if (!slot.live) continue;
            loop.cancel(.{ .index = @intCast(index), .generation = slot.generation });
        }
    }

    /// Delivers what is due, moving the clock to the next event when nothing is, by at most
    /// `wait_ns`.
    pub fn tick(loop: *Loop, events: []Event, wait_ns: u64) TickError!u32 {
        // What rotor checks on a tick's entry, on every backend since 0.4.0: space for one event
        // and for no more than a batch, and a wait no longer than `wait_ns_max`. Each halts there.
        assert(events.len >= 1 and events.len <= limits.batch_max);
        assert(wait_ns <= limits.wait_ns_max);
        perform.materialize(loop);
        if (loop.next_due() == null or loop.next_due().? > loop.now_ns) {
            const horizon = loop.now_ns + wait_ns;
            const due = loop.next_due() orelse horizon;
            loop.now_ns = @min(due, horizon);
            perform.materialize(loop);
        }
        var delivered: u32 = 0;
        while (delivered < events.len) {
            const index = loop.first_due() orelse break;
            events[delivered] = loop.take_pending(index);
            delivered += 1;
        }
        return delivered;
    }

    /// The earliest instant anything is due: a queued event, or a delivery the network holds.
    fn next_due(loop: *const Loop) ?u64 {
        var due: ?u64 = perform.next_delivery_due(loop);
        for (loop.pending[0..loop.pending_count]) |*pending| {
            if (due == null or pending.due_ns < due.?) due = pending.due_ns;
        }
        return due;
    }

    /// The queued event due first, by instant then by the order it was queued in.
    fn first_due(loop: *const Loop) ?u32 {
        var best: ?u32 = null;
        for (loop.pending[0..loop.pending_count], 0..) |*pending, index| {
            if (pending.due_ns > loop.now_ns) continue;
            if (best) |current| {
                const other = &loop.pending[current];
                if (pending.due_ns > other.due_ns) continue;
                if (pending.due_ns == other.due_ns and pending.sequence > other.sequence) continue;
            }
            best = @intCast(index);
        }
        return best;
    }

    fn take_pending(loop: *Loop, index: u32) Event {
        const pending = loop.pending[index];
        loop.pending_count -= 1;
        loop.pending[index] = loop.pending[loop.pending_count];
        if (pending.final) {
            const slot = &loop.slots[pending.slot];
            assert(slot.live);
            slot.* = .{};
            loop.live -= 1;
        }
        return pending.event;
    }

    /// Ticks until nothing is in flight, or gives up after `drain_rounds_max` ticks, which is an
    /// operation nobody ended: a multishot receive left running.
    pub fn drain(loop: *Loop, scratch: []Event) DrainError!void {
        var rounds: u32 = 0;
        while (rounds < limits.drain_rounds_max) : (rounds += 1) {
            if (loop.live == 0) return;
            _ = try loop.tick(scratch, limits.wait_ns_max);
        }
        if (loop.live != 0) return error.Timeout;
    }

    // Buffers.

    /// The lowest group id that no caller holds, as rotor reserves it (rotor decision 29).
    pub fn reserve_buffer_group(loop: *Loop) error{BufferGroupsFull}!types.BufferGroup {
        if (loop.reserved == limits.buffer_groups_max) return error.BufferGroupsFull;
        loop.reserved += 1;
        return @enumFromInt(loop.reserved - 1);
    }

    pub fn provide_datagram_buffers(
        loop: *Loop,
        group_id: types.BufferGroup,
        memory: []align(buffers.group_alignment) u8,
        count: u16,
        buffer_bytes: u32,
        group: types.GroupOptions,
    ) buffers.ProvideError!void {
        assert(buffer_bytes > types.prefix_bytes(group));
        loop.group_options = group;
        return loop.provide_buffers(group_id, memory, count, buffer_bytes);
    }

    pub fn provide_buffers(
        loop: *Loop,
        group_id: types.BufferGroup,
        memory: []align(buffers.group_alignment) u8,
        count: u16,
        buffer_bytes: u32,
    ) buffers.ProvideError!void {
        assert(@intFromEnum(group_id) < loop.reserved);
        assert(memory.len >= buffers.group_bytes(count, buffer_bytes));
        loop.groups[@intFromEnum(group_id)] = buffers.Group.init(memory, count, buffer_bytes);
    }

    pub fn provided_buffer(loop: *const Loop, group_id: types.BufferGroup, buffer_id: u16) []u8 {
        assert(@intFromEnum(group_id) < loop.reserved);
        return loop.groups[@intFromEnum(group_id)].bytes_of(buffer_id);
    }

    pub fn give_back_buffer(loop: *Loop, group_id: types.BufferGroup, buffer_id: u16) void {
        assert(@intFromEnum(group_id) < loop.reserved);
        loop.groups[@intFromEnum(group_id)].give_back(buffer_id);
    }

    /// The datagram an event of group `group_id` names: one call, the only reader of such a
    /// buffer.
    pub fn datagram(loop: *const Loop, group_id: types.BufferGroup, event: Event) types.Delivery {
        assert(!event.flags.message);
        assert(event.result >= 0);
        const buffer = loop.provided_buffer(group_id, event.flags.buffer_id);
        return buffers.read_delivery(buffer, @intCast(event.result), loop.group_options);
    }

    pub fn register_buffers(loop: *Loop, registered: []const []u8) buffers.RegisterError!void {
        _ = loop;
        _ = registered;
    }

    pub fn register_descriptors(loop: *Loop, descriptors: []const types.Descriptor) buffers.RegisterError!void {
        _ = loop;
        _ = descriptors;
    }
};

test "a loop reserves each group id once, from the lowest, and refuses one more" {
    // As rotor does, so that two libraries on one loop never name one group (rotor decision 29).
    var loop: Loop = undefined;
    var memory: [0]u8 align(constants.memory_alignment) = undefined;
    try loop.init(&memory, &.{ .operations = 1 });
    for (0..limits.buffer_groups_max) |index| {
        try std.testing.expectEqual(index, @intFromEnum(try loop.reserve_buffer_group()));
    }
    try std.testing.expectError(error.BufferGroupsFull, loop.reserve_buffer_group());
    loop.deinit();
}

test {
    _ = perform;
}
