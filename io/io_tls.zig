//! The engine's TLS, over a session type (docs/design.md §21: the session interface and the TLS rules).
//! A connection to a TLS server handshakes between its connect and its first query (rule 1).
//! The records the session makes are sealed as it makes them and wait in the connection's
//! records buffer with the queries sealed after them, going out in the order they were sealed
//! (rule 2); a send lends the buffer to the loop until its final event (rule 3). Records received
//! go to the session whole (rule 7). An idle connection says `close_notify` before it closes
//! (rule 5), and a resumed handshake that fails is answered by a full one (rule 8).
//!
//! Free functions over the engine, split out of `io_tcp.zig` so each is scored on its own.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const tcp = @import("io_tcp.zig");
const frame_module = @import("io_tcp_frame.zig");
const queue_module = @import("io_tcp_queue.zig");
const ring = @import("io_tcp_queue_ring.zig");
const reset_module = @import("io_reset.zig");
const context_module = @import("io_context.zig");

/// No TLS: the engine's default. It holds nothing, and `init` refuses a TLS configuration, so
/// none of its functions is ever called.
pub const None = struct {
    pub const enabled = false;
    pub const out_bytes_max: usize = 0;
    pub const Error = error{Failed};
    pub const Context = struct {};
    pub const Ticket = struct {};
    pub const Handshake = enum { going, done };
    pub const Opened = union(enum) { data: usize, nothing, closed };
    pub const Alert = enum { record_overflow };

    pub fn start(_: *None, _: anytype) Error!void {
        unreachable;
    }
    pub fn lifetime_ns(_: *const Ticket) u64 {
        unreachable;
    }
    pub fn take_out(_: *None, _: []u8) usize {
        unreachable;
    }
    pub fn handshake(_: *None, _: []u8) Error!Handshake {
        unreachable;
    }
    pub fn seal(_: *None, _: []const u8) Error!void {
        unreachable;
    }
    pub fn open(_: *None, _: []u8, _: []u8) Error!Opened {
        unreachable;
    }
    pub fn take_ticket(_: *None) ?Ticket {
        unreachable;
    }
    pub fn stage_alert(_: *None, _: Alert) void {
        unreachable;
    }
    pub fn close(_: *None) void {
        unreachable;
    }
    pub fn wipe(_: *None) void {}
};

/// One connection's TLS: its session, the record it is reading, and the records sealed and not
/// yet gone. With `None` the buffers hold nothing.
pub fn State(comptime Session: type) type {
    const in_bytes = if (Session.enabled) limits.tls_record_in_bytes_max else 0;
    const out_bytes = if (Session.enabled) limits.tls_records_out_bytes_max else 0;
    return struct {
        session: Session = .{},
        /// The ticket this opening resumes with, spent from its server's, and when it came
        /// (rule 8).
        ticket: ?Session.Ticket = null,
        ticket_since_ns: u64 = 0,
        record_in: [in_bytes]u8 = undefined,
        record_in_used: usize = 0,
        /// Sealed records, oldest first, from `out_head` to `out_tail`: the head entry's are the
        /// ones in flight.
        out: [out_bytes]u8 = undefined,
        out_head: u16 = 0,
        out_tail: u16 = 0,
    };
}

/// A ticket a server's session gave, and when (rule 8).
pub fn Kept(comptime Session: type) type {
    return struct { ticket: Session.Ticket, since_ns: u64 };
}

/// Whether the engine's connections speak TLS: every server does, or none (§21).
pub fn uses_tls(self: anytype) bool {
    return self.config.uses_tls();
}

// Tickets (rule 8).

/// Keeps the newest ticket a session of `server`'s was given.
fn keep(self: anytype, server: u8, ticket: anytype, now_ns: u64) void {
    self.tls_tickets[server] = .{ .ticket = ticket, .since_ns = now_ns };
}

/// Spends `server`'s ticket on the opening in slot `at`, unless it has lapsed: at its own
/// lifetime, or seven days after it came, whichever is sooner (RFC 9846 §4.7.1). A ticket is used
/// once, since reuse lets an observer link two connections (§C.4).
pub fn spend(self: anytype, at: u8, server: u8, now_ns: u64) void {
    const Session = @TypeOf(self.*).Tls;
    const connection = &self.connections[at];
    connection.tls.ticket = null;
    const kept = self.tls_tickets[server] orelse return;
    self.tls_tickets[server] = null;
    if (!fresh(Session, &kept, now_ns)) return;
    connection.tls.ticket = kept.ticket;
    connection.tls.ticket_since_ns = kept.since_ns;
}

/// Whether a kept ticket may still be used: before its own lifetime ends, and before seven days
/// have passed since it came, whichever is sooner (RFC 9846 §4.7.1). A QUIC connection's ticket
/// is a TLS ticket, and lapses the same way (docs/design.md §24, request rule 10).
pub fn fresh(comptime Session: type, kept: *const Kept(Session), now_ns: u64) bool {
    const age_ns = now_ns -| kept.since_ns;
    const lifetime_ns = @min(Session.lifetime_ns(&kept.ticket), limits.tls_ticket_age_ns_max);
    return age_ns < lifetime_ns;
}

// The handshake (rules 1 and 4).

/// A connection to a TLS server came up: the session starts, with the ticket its opening spent,
/// and its first flight goes (rule 1). A session that cannot start fails the connection, and no
/// server took part (docs/design.md §5, The cause of a failure).
pub fn begin(self: anytype, at: u8, now_ns: u64) void {
    const connection = &self.connections[at];
    const server = &self.config.servers[connection.server];
    assert(connection.state == .handshaking);
    connection.tls.session.start(.{
        .tls = &server.tls.?,
        .ticket = connection.tls.ticket,
        .ticket_age_ns = now_ns -| connection.tls.ticket_since_ns,
        .context = context_module.of_tls(self),
        .now_ns = now_ns,
    }) catch return tcp.fail(self, at, .local, now_ns);
    _ = make_records(self, at, now_ns);
}

/// A chunk of a TLS connection's stream: taken whole, and every whole record in the buffer handed
/// to the session, oldest first. The partial record after them stays, and none waits for a chunk
/// that may not come (rule 7).
pub fn take(self: anytype, at: u8, bytes: []const u8, now_ns: u64) void {
    const connection = &self.connections[at];
    const state = &connection.tls;
    // The buffer holds a partial record at most, and space for a chunk past it. Every whole record
    // left with the chunk that made it whole, and `record_len` refused a longer record.
    assert(bytes.len <= limits.tcp_chunk_bytes_max);
    assert(state.record_in_used + bytes.len <= state.record_in.len);
    @memcpy(state.record_in[state.record_in_used..][0..bytes.len], bytes);
    state.record_in_used += bytes.len;
    var start: usize = 0;
    var records: usize = 0;
    while (records < limits.tls_records_per_buffer_max) : (records += 1) {
        const whole = record_len(state.record_in[start..state.record_in_used]) catch return overflow(self, at, now_ns);
        if (whole == 0) break;
        // A connection that failed, or opens again, keeps nothing of this opening's (rule 8). One
        // that refused the record is closing, and passes the rest over unread (rules 4 and 5).
        if (!read_record(self, at, state.record_in[start..][0..whole], now_ns) and connection.state != .closing) return;
        start += whole;
    }
    // Each record is at least its header, so the bound never leaves a whole record behind.
    assert((record_len(state.record_in[start..state.record_in_used]) catch unreachable) == 0);
    const rest = state.record_in_used - start;
    std.mem.copyForwards(u8, state.record_in[0..rest], state.record_in[start..state.record_in_used]);
    state.record_in_used = rest;
}

/// A record header longer than TLS allows: "An endpoint that receives a record from its peer with
/// TLSCiphertext.length larger than 2^14 + 256 octets MUST terminate the connection with a
/// "record_overflow" alert" (RFC 9846 §5.2). Once up, the session stages that alert, and the
/// connection ends as a refused record ends it (rule 4). Before that, chapulin seals no alert, so
/// the connection closes at once (docs/design.md §16 decision 62). A closing connection reads
/// nothing more (rule 5), so the header does not end it before its alert has gone. No record
/// past the header can be read, so the buffer drops what it holds.
fn overflow(self: anytype, at: u8, now_ns: u64) void {
    const connection = &self.connections[at];
    switch (connection.state) {
        .handshaking => tcp.fail(self, at, .handshake, now_ns),
        .up => {
            connection.tls.session.stage_alert(.record_overflow);
            refuse(self, at, .closed, now_ns);
        },
        else => assert(connection.state == .closing),
    }
    connection.tls.record_in_used = 0;
    assert(connection.state == .closing or connection.state == .closed);
}

/// The octets of the first whole record, zero while it has not all arrived. A record longer than
/// TLS allows can never be whole, and ends the connection (RFC 9846 §5.2).
fn record_len(bytes: []const u8) error{Overflow}!usize {
    const header = constants.tls_record_header_bytes;
    if (bytes.len < header) return 0;
    const body = std.mem.readInt(u16, bytes[constants.tls_record_length_at..][0..@sizeOf(u16)], .big);
    // "The length MUST NOT exceed 2^14 + 256 bytes" (RFC 9846 §5.2).
    if (body > limits.tls_record_body_bytes_max) return error.Overflow;
    if (bytes.len < header + body) return 0;
    return header + body;
}

/// One whole record, as the connection's stage reads it. False when the connection is no longer
/// the one that read it, and the rest of the chunk is not its to read.
fn read_record(self: anytype, at: u8, record: []u8, now_ns: u64) bool {
    return switch (self.connections[at].state) {
        .handshaking => shake(self, at, record, now_ns),
        .up => open(self, at, record, now_ns),
        // A closing connection said its last, and reads nothing more.
        else => true,
    };
}

fn shake(self: anytype, at: u8, record: []u8, now_ns: u64) bool {
    const connection = &self.connections[at];
    const step = connection.tls.session.handshake(record) catch {
        // A resumed handshake that fails is not the server's failure (rule 8).
        if (connection.tls.ticket != null) tcp.retry_full(self, at, now_ns) else refuse(self, at, .handshake, now_ns);
        return false;
    };
    if (!make_records(self, at, now_ns)) return false;
    if (step == .done) {
        connection.state = .up;
        tcp.notify_all(self, at, now_ns, null);
    }
    return true;
}

/// A handshake the session refused, not resumed, or a record it refused once up: every lookup on
/// the connection is told and leaves it, its queries not yet sealed leave with their buffers, and
/// the session's fatal alert goes out behind what is sealed before the connection closes, as an
/// idle close's `close_notify` does (rules 4 and 5). "Whenever an implementation encounters a
/// fatal error condition, it SHOULD send an appropriate fatal alert" (RFC 9846 §6.2). A session
/// that staged no alert closes the connection once what is sealed has gone, or at once. `quit`
/// ends a connection the same way, its session's `close_notify` staged in place of an alert. The
/// lookups receive `reason`: `handshake`, or `closed` once up.
fn refuse(self: anytype, at: u8, reason: cocuyo.Reason, now_ns: u64) void {
    const connection = &self.connections[at];
    assert(connection.state == .handshaking or connection.state == .up);
    tcp.abandon(self, at, reason, now_ns);
    queue_module.drop_unsealed(self, at);
    connection.state = .closing;
    // It is idle from now, so the idle close's wait bounds it (docs/design.md §16 decision 49).
    connection.idle_since_ns = now_ns;
    if (!make_records(self, at, now_ns)) return;
    if (connection.queue.count == 0) tcp.shut(self, at);
    assert(connection.users == 0);
}

/// Ends a connection that is up, whose stream it cannot read past a message: a prefix says more
/// than it assembles (the stream's rule 11). The session is sound and the peer is still there.
/// So the session says `close_notify` first, as RFC 9846 §6.1 asks: "Each party MUST send a
/// "close_notify" alert before closing its write side of the connection". Then the connection
/// ends as a refused record ends it (rule 5).
pub fn quit(self: anytype, at: u8, now_ns: u64) void {
    const connection = &self.connections[at];
    assert(connection.state == .up);
    connection.tls.session.close();
    refuse(self, at, .closed, now_ns);
    assert(connection.state == .closing or connection.state == .closed);
}

/// A record once up: an answer's octets go to the connection's framing, a ticket is kept, and
/// what the session answered of its own accord goes out (rule 2). The peer's close or a record
/// the session refuses fails the connection.
fn open(self: anytype, at: u8, record: []u8, now_ns: u64) bool {
    const connection = &self.connections[at];
    // The frame holds a partial message at most, and space for a record's body past it (the
    // stream's rule 11). The session needs no more space than the body.
    assert(connection.used + record.len - constants.tls_record_header_bytes <= connection.frame.len);
    const opened = connection.tls.session.open(record, connection.frame[connection.used..]) catch {
        // "If the decryption fails, the receiver MUST terminate the connection" (RFC 9846 §5.2),
        // the session's alert said first (rule 4).
        refuse(self, at, .closed, now_ns);
        return false;
    };
    if (connection.tls.session.take_ticket()) |ticket| keep(self, connection.server, ticket, now_ns);
    if (!make_records(self, at, now_ns)) return false;
    switch (opened) {
        .data => |count| {
            connection.used += count;
            if (!frame_module.deliver(self, at, now_ns)) return false;
        },
        .nothing => {},
        .closed => {
            tcp.fail(self, at, .closed, now_ns);
            return false;
        },
    }
    return true;
}

// Sealing (rules 2 and 3).

/// Collects what the session made as one entry of its own records, sealed now: after what is
/// sealed already and ahead of every query that is not (rule 2). False when the connection
/// failed: no space was left, or the loop refused the send.
pub fn make_records(self: anytype, at: u8, now_ns: u64) bool {
    const connection = &self.connections[at];
    const end = take_out(self, at) orelse {
        tcp.fail(self, at, tcp.reason_of(self, at, .local), now_ns);
        return false;
    };
    if (end == connection.tls.out_tail) return true;
    connection.tls.out_tail = end;
    const queue = &connection.queue;
    // Behind an entry of the session's own records that has not started, they join it: the two
    // go out together, in the order they were made (rule 2).
    if (queue.sealed > 1 and !queue.at(queue.sealed - 1).is_query()) {
        queue.slot_at(queue.sealed - 1).end = end;
        return true;
    }
    queue.insert_sealed(.{ .slot = ring.records, .end = end });
    queue_module.pump(self, at, now_ns);
    return self.connections[at].state != .closed;
}

/// Seals the head's query as it goes (rule 2). False when the connection failed: the session
/// refused to seal.
///
/// The records buffer has space for what the session made, and an assertion holds it
/// (docs/design.md §17 question 66):
///
/// - `pump` seals a query only when nothing is sealed and no send is in flight. Every record in
///   the buffer belongs to an entry that is sealed, so the buffer holds none, and all of it is
///   space.
/// - The handshake's first records went into the same empty buffer, and `take_out` asked for the
///   same space then. A connection whose session asks for more fails before it is up.
pub fn seal(self: anytype, at: u8, slot: u16, now_ns: u64) bool {
    const connection = &self.connections[at];
    assert(connection.queue.sealed == 0 and !connection.sending);
    // Nothing sealed is left in the buffer.
    assert(connection.tls.out_head == connection.tls.out_tail);
    const query = self.send_buffers[slot][0..self.send_lengths[slot]];
    connection.tls.session.seal(query) catch {
        tcp.fail(self, at, .closed, now_ns);
        return false;
    };
    const end_or_null = take_out(self, at);
    assert(end_or_null != null);
    const end = end_or_null.?;
    assert(end > connection.tls.out_tail);
    connection.tls.out_tail = end;
    connection.queue.first_pointer().end = end;
    connection.queue.sealed = 1;
    return true;
}

/// Moves what the session made to the end of the records buffer, and returns where it ends.
/// Null when it could not fit: sealed bytes the loop holds are never moved (rule 3), so the space
/// is what is left behind them, or the whole buffer once nothing is in flight.
fn take_out(self: anytype, at: u8) ?u16 {
    const Session = @TypeOf(self.*).Tls;
    const connection = &self.connections[at];
    const state = &connection.tls;
    // No octet is written while a send of another opening may read it (rule 3).
    assert(writable(connection));
    if (!connection.sending and state.out_head > 0) {
        // No send reads the buffer, so its records may move to its start.
        assert(connection.records_send == null);
        assert(state.out_head <= state.out_tail);
        const kept = state.out_tail - state.out_head;
        std.mem.copyForwards(u8, state.out[0..kept], state.out[state.out_head..state.out_tail]);
        connection.queue.shift_ends(state.out_head);
        state.out_head = 0;
        state.out_tail = kept;
    }
    // The head's send reads records in front of `out_tail`, and the write goes behind them.
    if (connection.sending) assert(connection.queue.first().?.end <= state.out_tail);
    const space = state.out[state.out_tail..];
    if (space.len < Session.out_bytes_max) return null;
    const made = state.session.take_out(space);
    // The session writes inside the space it is given, so the end is inside the buffer.
    assert(made <= space.len);
    return state.out_tail + @as(u16, @intCast(made));
}

/// Whether the records buffer may be written: no send reads it, or the one that does is the head's
/// send of this opening. That send reads sealed records in front of `out_tail`, and a write goes
/// behind them (rule 3).
fn writable(connection: anytype) bool {
    const sender = connection.records_send orelse return true;
    const head = connection.queue.first() orelse return false;
    return connection.sending and head.slot == sender;
}

/// What is left to send of the head, whose sealed records end at `end`.
pub fn pending(self: anytype, at: u8, end: u16) []const u8 {
    const connection = &self.connections[at];
    const from = connection.tls.out_head + connection.sent_bytes;
    assert(from < end);
    return connection.tls.out[from..end];
}

/// The head's records went whole: the buffer up to `end` is free again.
pub fn sent_through(self: anytype, at: u8, end: u16) void {
    const state = &self.connections[at].tls;
    assert(end <= state.out_tail);
    state.out_head = end;
    if (state.out_head == state.out_tail) {
        state.out_head = 0;
        state.out_tail = 0;
    }
}

// Closing (rule 5).

/// An idle connection that is up says `close_notify`, and closes once that has gone. The idle
/// close's wait starts again now, and bounds the close (docs/design.md §16 decision 49).
pub fn close(self: anytype, at: u8, now_ns: u64) void {
    const connection = &self.connections[at];
    assert(connection.state == .up and connection.users == 0);
    // The connection had been idle for the wait already.
    assert(now_ns -| connection.idle_since_ns >= self.tcp_idle_ns);
    say_close_notify(self, at, now_ns);
}

/// A connection that is up and that no lookup is on says `close_notify`, and closes once that has
/// gone: at the idle close, and with no wait at the last leave of a marked connection (§16
/// decision 54). The idle close's wait starts now, and bounds the close (decision 49).
pub fn say_close_notify(self: anytype, at: u8, now_ns: u64) void {
    const connection = &self.connections[at];
    assert(connection.state == .up and connection.users == 0);
    // No query's send is in flight: the leave during one shuts the connection (decision 53).
    assert(!queue_module.query_in_flight(self, at));
    connection.state = .closing;
    connection.idle_since_ns = now_ns;
    connection.tls.session.close();
    _ = make_records(self, at, now_ns);
}

/// Everything of a connection's TLS but what outlives it: the session's secrets wiped, and every
/// field back to its default but the records in and out, whose bytes nothing reads past their
/// counts. The records out may still be the loop's (§21, TLS rule 3), so they are not written.
pub fn reset(connection: anytype) void {
    connection.tls.session.wipe();
    reset_module.defaults_except(@TypeOf(connection.tls), &connection.tls, &.{ "record_in", "out" });
}

comptime {
    // A sealed entry's end fits the queue's u16.
    assert(limits.tls_records_out_bytes_max <= std.math.maxInt(u16));
}

// Tests.

const testing = std.testing;

test "a record is whole once its body has come, and one longer than TLS allows never is" {
    const header = constants.tls_record_header_bytes;
    var bytes: [header + 3]u8 = .{ 23, 3, 3, 0, 3, 'a', 'b', 'c' };
    try testing.expectEqual(@as(usize, 0), try record_len(bytes[0 .. header - 1]));
    try testing.expectEqual(@as(usize, 0), try record_len(bytes[0 .. header + 2]));
    try testing.expectEqual(@as(usize, header + 3), try record_len(&bytes));
    // "The length MUST NOT exceed 2^14 + 256 bytes" (RFC 9846 §5.2): one octet over is refused
    // at the header, before its body could fill the buffer.
    std.mem.writeInt(u16, bytes[constants.tls_record_length_at..][0..@sizeOf(u16)], limits.tls_record_body_bytes_max + 1, .big);
    try testing.expectError(error.Overflow, record_len(bytes[0..header]));
    std.mem.writeInt(u16, bytes[constants.tls_record_length_at..][0..@sizeOf(u16)], limits.tls_record_body_bytes_max, .big);
    try testing.expectEqual(@as(usize, 0), try record_len(bytes[0..header]));
}
