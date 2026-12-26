//! Driving the table: what every lookup wants, done (docs/design.md §19 step 13). Free
//! functions over the engine, split out of `engine.zig` so each is scored on its own.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const rotor = @import("rotor");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const udp = @import("io_udp.zig");
const tcp = @import("io_tcp.zig");
const kept_module = @import("io_kept.zig");
const results_module = @import("io_results.zig");
const send_module = @import("io_send.zig");
const queue_module = @import("io_tcp_queue.zig");
const mark_module = @import("io_tcp_mark.zig");
const request_module = @import("io_request.zig");
const request_connection = @import("io_request_connection.zig");
const request_tend = @import("io_request_connection_tend.zig");
const channel_module = @import("io_channel.zig");
const channel_link = @import("io_channel_link.zig");
const operations = @import("io_operations.zig");

/// Shuts first each link that has closed for `quic_idle_ns`, and reads its channel (§24, request
/// rule 24). Then it polls the table for what every lookup wants and does it, until nothing is
/// left: a send out or held, a connection asked for, a request taken, an end handed to `results`.
/// Then it cancels every request that its lookup left, and closes the idle connections. It admits
/// each lookup that waits for a connection slot (docs/design.md §19 step 13, the stream's rule 12).
/// Last, it tends the sockets and the connections, and moves the timer to the soonest deadline
/// (§24, request rules 6, 9 and 11).
///
/// The table offers a lookup once for each thing it has to do (§11, §16 decision 20), so the
/// drive ends when the ready list does. A lookup can be offered again inside one drive, when a
/// connection it asks for is already up or refuses it, and the bound counts that: one drive
/// polls a lookup `drive_polls_per_lookup_max` times at most (the stream's rule 8). A lookup
/// whose end was reported already is the one the drive refuses, and a run of refusals as long as
/// the table is deep ends it as well.
pub fn drive(self: anytype, now_ns: u64) void {
    channel_link.shut_lapsed(self, now_ns);
    var polls: usize = 0;
    var refused: usize = 0;
    const polls_max = self.slots.len * limits.drive_polls_per_lookup_max;
    while (polls < polls_max and refused <= self.resolver.in_flight()) : (polls += 1) {
        const event = self.resolver.poll(now_ns, &self.scratch) orelse break;
        if (act(self, event, now_ns)) refused = 0 else refused += 1;
    }
    queue_module.assert_none_held(self);
    mark_module.assert_marks(self);
    if (channel_module.carries(self)) channel_module.cancel_left(self, now_ns) else request_module.cancel_left(self, now_ns);
    tcp.close_idle(self, now_ns);
    request_connection.close_idle(self, now_ns);
    channel_module.close_idle(self, now_ns);
    tcp.admit(self, now_ns);
    tcp.tend(self);
    tend_sockets(self);
    request_tend.tend(self, now_ns);
    channel_link.tend(self, now_ns);
    arm_timer(self, now_ns);
}

/// Takes the lookup a slot now holds: one `start` began, or a walk's for keys, which the table
/// began and the engine meets at its first event (docs/design.md §25 step 15).
pub fn adopt(self: anytype, handle: cocuyo.Handle) void {
    self.handles[handle.index] = handle;
    // The buffer may still be lent to a send of the lookup the slot held before: it stays lent
    // until that send's final event (the stream's rule 6).
    self.held[handle.index] = null;
    self.reported[handle.index] = false;
    // The lookup before in the slot left its connection and any wait for a connection slot at its
    // end (the stream's rule 12).
    assert(self.tcp_connection[handle.index] == null);
    assert(!self.tcp_waiting[handle.index]);
}

/// True when the lookup moved on, false when it asked for what it has already been given.
fn act(self: anytype, event: cocuyo.Event, now_ns: u64) bool {
    const index = event.handle.index;
    if (!std.meta.eql(self.handles[index], event.handle)) adopt(self, event.handle);
    tcp.follow(self, index, now_ns);
    switch (event.action) {
        .send_udp => |send| send_module.ask(self, index, .{ .udp = .{ .server = send.server, .bytes = send.message_bytes } }, now_ns),
        .connect_tcp => tcp.want(self, index, now_ns),
        .send_tcp => |send| send_module.ask(self, index, .{ .tcp = send.message_bytes }, now_ns),
        .done => |answer| return report(self, index, .{ .answer = answer }, now_ns),
        .failed => |failure| return report(self, index, .{ .failure = failure }, now_ns),
        // A walk's lookup ended. `tcp.follow` took it off its connection, and its request is
        // cancelled after the drive, so the slot is the table's to free (§17 question 100).
        .walked => self.resolver.release(event.handle),
        .wait_until_ns => unreachable,
        .send_request => |send| if (channel_module.carries(self))
            channel_module.take(self, index, send, now_ns)
        else
            request_module.take(self, index, send, now_ns),
    }
    return true;
}

/// Hands one lookup's end to `results`, once. False when it was handed over already and the
/// slot is only waiting for `take`.
///
/// The cache is not written here: the table writes it, through the `Memory` `init` put under it,
/// so what may be remembered is decided in one place for every caller (docs/design.md §20).
fn report(self: anytype, index: usize, outcome: results_module.Outcome, now_ns: u64) bool {
    if (self.reported[index]) return false;
    self.reported[index] = true;
    tcp.release(self, index, now_ns);
    self.results.push(.{ .handle = self.handles[index], .outcome = outcome });
    self.attached.announce();
    return true;
}

/// What a drive does last, server by server (docs/design.md §19 step 13, the datagram's rules 1,
/// 4 and 5). A draining socket nothing is pending on is closed, which makes space for a port that
/// has carried its share (`Config.udp_queries_per_port`, c-ares `udp_max_queries`) to be
/// replaced at once, whoever waits on it: the old one drains. A port replaced with nothing pending
/// on it is closed at once. Then each socket with no receive is given one, since a refusal is not
/// a reason to go deaf.
fn tend_sockets(self: anytype) void {
    var server: u8 = 0;
    while (server < self.sockets.count) : (server += 1) {
        close_if_drained(self, server);
        if (self.sockets.is_due(self, server)) self.sockets.rotate(self, server) catch {};
        close_if_drained(self, server);
        self.sockets.tend(self, server);
    }
}

fn close_if_drained(self: anytype, server: u8) void {
    if (!self.sockets.draining[server].open) return;
    if (is_drain_pending(self, server)) return;
    self.sockets.close_draining(self.loop, server);
}

/// Whether server `server`'s draining socket is still has something pending: the answer to a query that
/// left from it for a lookup still waiting on that server or for an open try of one, or the end of
/// a send from it that still holds a slot's buffer.
fn is_drain_pending(self: anytype, server: u8) bool {
    const epoch = self.sockets.draining[server].epoch;
    for (self.slots[0..], 0..) |*slot, index| {
        const from = self.sent_from[index] orelse continue;
        if (from.server != server or from.epoch != epoch) continue;
        if (self.send_in_flight[index]) return true;
        if (!slot.occupied) continue;
        const lookup = &slot.lookup;
        if (lookup.state == .awaiting_udp and lookup.server_slot() == server) return true;
    }
    // An open try that went out from it still waits for its answer (§16 decision 66).
    return kept_module.has_open_try(self, server, epoch);
}

/// One rotor timer at the soonest of the table's deadline and each request connection's, moved
/// when that moves (docs/design.md §24, request rule 11). The timer is one place, so one timer is
/// in flight at most: a deadline that moves cancels the current timer, and the next timer waits
/// for the cancelled one's end (§26, one operation for each place).
fn arm_timer(self: anytype, now_ns: u64) void {
    if (self.closing) return;
    const requests_due = earliest(request_tend.next_deadline(self), channel_module.next_deadline(self));
    const due = earliest(self.resolver.next_deadline_ns(), requests_due);
    if (self.timer_id != null) {
        if (due == self.timer_due_ns) return;
        const handle = self.timer_handle orelse return;
        self.loop.cancel(handle);
        self.timer_handle = null;
        self.timer_due_ns = null;
        return;
    }
    assert(self.timer_handle == null);
    self.timer_due_ns = due;
    const deadline = due orelse return;
    const operation: rotor.Operation = .timer(undefined, deadline -| now_ns, 0);
    const submitted = operations.submit(self, .{ .kind = .timer, .index = 0 }, operation) orelse return;
    self.timer_id = submitted.id;
    self.timer_handle = submitted.handle;
}

fn earliest(a: ?u64, b: ?u64) ?u64 {
    const first = a orelse return b;
    const second = b orelse return a;
    return @min(first, second);
}
