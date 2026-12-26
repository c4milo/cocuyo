//! What the loop and the transport say of a request connection (docs/design.md §24, request rules
//! 2, 5, 7, 8, 10 and 11): a datagram's send ended, a datagram arrived, the timer came, and what
//! the transport made of each, read with `next` one thing at a time.
//!
//! Free functions over the engine, split out of `io_request.zig` so each is scored on its own.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const core = @import("core");
const rotor = @import("rotor");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const request_module = @import("io_request.zig");
const connection_module = @import("io_request_connection.zig");

/// The connection an event names, or null for an opening of the slot that is gone, whose events
/// change nothing (the stream's rule 2, as a TCP connection's are).
fn current_of(self: anytype, index: usize) ?u8 {
    const server: u8 = @intCast(index & constants.quic_server_mask);
    const incarnation: u32 = @truncate(index >> constants.quic_incarnation_shift);
    assert(server < self.quic.connections.len);
    const connection = &self.quic.connections[server];
    if (connection.state == .closed or connection.incarnation != incarnation) return null;
    return server;
}

/// A datagram's send ended: the slot's buffer comes back, whichever opening lent it. A send that
/// failed fails its connection, and a closing connection with nothing more to say closes
/// (request rules 7 to 9).
pub fn on_send_event(self: anytype, index: usize, event: rotor.Event, now_ns: u64) void {
    if (comptime !@TypeOf(self.*).Quic.enabled) return;
    const slot = &self.quic.sends[index & constants.quic_server_mask];
    // Only a send's final event returns the buffer, and every send the engine submits lends it.
    assert(slot.is_borrowed);
    slot.is_borrowed = false;
    const server = current_of(self, index) orelse return;
    if (event.outcome()) |_| {} else |_| return connection_module.fail(self, server, connection_module.reason_of(self, server, .handshake), now_ns);
    const connection = &self.quic.connections[server];
    if (connection.state != .closing) return;
    if (connection.made == 0) connection.made = @intCast(connection.transport.output(&slot.bytes, now_ns));
    if (connection.made == 0) connection_module.closed(self, server, now_ns);
}

/// A datagram arrived, or the receive ended. The datagram goes to the transport whole, and what it
/// made of it is read. A closing connection has said its last and reads nothing more (request
/// rule 9). A receive that ran out of buffers is armed again, and one that failed fails the
/// connection.
pub fn on_receive_event(self: anytype, index: usize, event: rotor.Event, now_ns: u64) void {
    if (comptime !@TypeOf(self.*).Quic.enabled) return;
    const server = current_of(self, index) orelse {
        if (event.flags.buffer) self.loop.give_back_buffer(self.group.id, event.flags.buffer_id);
        return;
    };
    const connection = &self.quic.connections[server];
    if (event.flags.buffer and !take_datagram(self, server, event, now_ns)) return;
    if (!event.is_final() or connection.state == .closed) return;
    connection.receive = null;
    if (event.outcome()) |_| {} else |err| {
        if (err != error.BuffersExhausted) return connection_module.fail(self, server, connection_module.reason_of(self, server, .handshake), now_ns);
    }
    // The next drive arms it again (`tend`).
}

/// Hands one datagram to the transport, gives its buffer back, and reads what the transport made
/// of it. False when the transport refused it, which fails the connection.
fn take_datagram(self: anytype, server: u8, event: rotor.Event, now_ns: u64) bool {
    const connection = &self.quic.connections[server];
    const closing = connection.state == .closing;
    var refused = false;
    if (!closing) {
        const delivery = self.loop.datagram(self.group.id, event);
        connection.transport.receive(delivery.bytes, now_ns) catch {
            refused = true;
        };
    }
    self.loop.give_back_buffer(self.group.id, event.flags.buffer_id);
    if (refused) {
        connection_module.fail(self, server, connection_module.reason_of(self, server, .handshake), now_ns);
        return false;
    }
    if (!closing) read_events(self, server, now_ns);
    return true;
}

/// The engine's timer came: each connection whose transport deadline has come is told, and what
/// that did is read (request rule 11).
pub fn expire_due(self: anytype, now_ns: u64) void {
    if (comptime !@TypeOf(self.*).Quic.enabled) return;
    for (self.quic.connections[0..], 0..) |*connection, at| {
        if (connection.state == .closed) continue;
        const due = connection.transport.deadline() orelse continue;
        if (due > now_ns) continue;
        connection.transport.expire(now_ns);
        read_events(self, @intCast(at), now_ns);
    }
}

/// Reads what the transport made of a datagram or an expiry, one thing at a time, until it has
/// nothing more or the connection fails. One answer or reset for each stream at most, and
/// `quic_connection_events_max` of the connection's own: what a flood leaves is read next time.
fn read_events(self: anytype, server: u8, now_ns: u64) void {
    const events_max = self.requests.len + limits.quic_connection_events_max;
    var events: usize = 0;
    while (events < events_max) : (events += 1) {
        const connection = &self.quic.connections[server];
        if (connection.state == .closed) return;
        const next = connection.transport.next(&self.answer) orelse return;
        switch (next) {
            .up => |alpn| up(self, server, alpn, now_ns),
            // A connection that failed before its handshake ended is refused, and one that
            // ended on its own or by the server is closed (docs/design.md §5, The cause of a
            // failure).
            .refused => connection_module.fail(self, server, .handshake, now_ns),
            .closed => connection_module.fail(self, server, connection_module.reason_of(self, server, .handshake), now_ns),
            .answered => |answered| answer(self, server, answered, now_ns),
            .reset => |stream| ended(self, server, stream, null, now_ns),
            .ticket => |ticket| self.quic.tickets[server] = .{ .ticket = ticket, .since_ns = now_ns },
        }
    }
}

/// The handshake ended. The connection is up only on the transport's protocol, and each waiting
/// request opens its stream in the order it was taken (request rules 2 and 4).
fn up(self: anytype, server: u8, alpn: []const u8, now_ns: u64) void {
    const connection = &self.quic.connections[server];
    assert(connection.state == .handshaking);
    // "DoQ support is indicated by selecting the Application-Layer Protocol Negotiation (ALPN)
    // token "doq" in the crypto handshake" (RFC 9250 §4.1). colibri's QUIC does not check it.
    if (!std.mem.eql(u8, alpn, constants.quic_alpn_doq)) return connection_module.fail(self, server, .handshake, now_ns);
    connection.state = .up;
    connection_module.open_waiting(self, server, now_ns);
}

/// A stream was answered. It holds one message and its prefix, and the message's ID is 0; anything
/// else is a protocol error, which fails the connection (request rule 5). An answer longer than the
/// engine's buffer fails it too.
fn answer(self: anytype, server: u8, answered: anytype, now_ns: u64) void {
    if (answered.len > self.answer.len) return connection_module.fail(self, server, .closed, now_ns);
    const message = doq_message(self.answer[0..answered.len]) orelse return connection_module.fail(self, server, .closed, now_ns);
    ended(self, server, answered.stream, message, now_ns);
}

/// The message a DoQ stream carries, or null for a protocol error. "All DNS messages ... sent over
/// DoQ connections MUST be encoded as a 2-octet length field followed by the message content"
/// (RFC 9250 §4.2), so a FIN before the prefix's octets have come, or octets after them, is an
/// error (§4.3.3). So is "a message with a non-zero Message ID" (§4.3.3). A message too short to
/// hold an ID goes to the lookup, which reads it as it reads any short message.
pub fn doq_message(bytes: []const u8) ?[]const u8 {
    const prefix = core.constants.tcp_prefix_bytes;
    if (bytes.len < prefix) return null;
    const message = bytes[prefix..];
    if (cocuyo.message_len(bytes[0..prefix]) != message.len) return null;
    if (message.len < @sizeOf(u16)) return message;
    if (std.mem.readInt(u16, message[0..@sizeOf(u16)], .big) != 0) return null;
    return message;
}

/// A stream ended: answered, or reset by the server when `answered` is null. The lookup receives it if
/// the request's try is open (request rules 5 and 7), and the slot is the pool's again. A DoQ answer's
/// `Age` is 0.
fn ended(self: anytype, server: u8, stream: u64, answered: ?[]const u8, now_ns: u64) void {
    // A stream the engine let go of: its request was cancelled, and whatever it carries tells
    // nobody (request rule 6).
    const index = request_module.of_stream(self, server, stream) orelse return;
    const request = &self.requests[index];
    // The current try's request, or an earlier try's that its lookup keeps open (§16 decision 66).
    if (request_module.open(self, index)) {
        if (answered) |message| {
            _ = self.resolver.on_request_answer(request.handle, request.transaction, message, 0, now_ns);
        } else {
            self.resolver.on_request_failed(request.handle, request.transaction, .reset, now_ns);
        }
    }
    request_module.free(self, index);
    const connection = &self.quic.connections[server];
    assert(connection.streams >= 1);
    connection.streams -= 1;
    if (connection.users() == 0) connection.idle_since_ns = now_ns;
}

// Tests.

const testing = std.testing;

test "a DoQ stream is one message after its prefix, with an ID of 0, or it is a protocol error" {
    const header_zero = [_]u8{ 0, 0, 0x81, 0x80 };
    try testing.expectEqualSlices(u8, &header_zero, doq_message(&([_]u8{ 0, 4 } ++ header_zero)).?);
    // A FIN before the prefix's octets have all come, and octets after them (RFC 9250 §4.3.3).
    try testing.expectEqual(@as(?[]const u8, null), doq_message(&([_]u8{ 0, 5 } ++ header_zero)));
    try testing.expectEqual(@as(?[]const u8, null), doq_message(&([_]u8{ 0, 3 } ++ header_zero)));
    try testing.expectEqual(@as(?[]const u8, null), doq_message(&[_]u8{0}));
    // A message whose ID is not 0 (RFC 9250 §4.2.1, §4.3.3).
    try testing.expectEqual(@as(?[]const u8, null), doq_message(&[_]u8{ 0, 4, 0, 1, 0x81, 0x80 }));
    // A message too short for an ID is the lookup's to refuse.
    try testing.expectEqualSlices(u8, &[_]u8{7}, doq_message(&[_]u8{ 0, 1, 7 }).?);
}
