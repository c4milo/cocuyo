//! What a drive does last to the request connections (docs/design.md §24, request rules 4 and 8,
//! the datagram's rule 1): a receive armed on each that has none, the streams the server's credit
//! now allows, and the datagram the transport has to send sent when the slot's buffer is back. The timer's
//! deadline, and the engine going away, are here too. Split from `io_request_connection.zig`.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const constants = @import("constants.zig");
const udp = @import("io_udp.zig");
const connection_module = @import("io_request_connection.zig");
const operations = @import("io_operations.zig");

/// Connection by connection: a receive armed on each socket that has none, the streams the
/// server's credit now allows, and the datagram the transport has to send sent when the buffer is back.
/// The loop may refuse either, and the next drive asks again.
pub fn tend(self: anytype, now_ns: u64) void {
    if (comptime !@TypeOf(self.*).Quic.enabled) return;
    for (self.quic.connections[0..], 0..) |*connection, at| {
        const server: u8 = @intCast(at);
        if (connection.state == .closed) continue;
        if (connection.receive == null) arm(self, server);
        connection_module.open_waiting(self, server, now_ns);
        if (connection.state != .closed) send(self, server, now_ns);
    }
}

/// Arms the connection's multishot receive, which every datagram from its server arrives on. A
/// receive of an earlier opening still in flight holds the place, and the receive waits for the
/// drive after that one's end (docs/design.md §26, one operation for each place).
pub fn arm(self: anytype, server: u8) void {
    const connection = &self.quic.connections[server];
    assert(connection.receive == null);
    const descriptor = connection.descriptor orelse return;
    const origin = connection_module.origin_of(self, .quic_receive, server);
    if (operations.busy(self, origin)) return;
    const operation: rotor.Operation = .receive_from(undefined, descriptor, self.group.id);
    if (operations.submit(self, origin, operation)) |submitted| connection.receive = submitted.handle;
}

/// Sends the next datagram the connection has to send, when the slot's buffer is not lent: the one the
/// loop refused before, or a new one the transport makes.
fn send(self: anytype, server: u8, now_ns: u64) void {
    const connection = &self.quic.connections[server];
    const slot = &self.quic.sends[server];
    if (slot.is_borrowed) return;
    if (connection.made == 0) connection.made = @intCast(connection.transport.output(&slot.bytes, now_ns));
    if (connection.made == 0) return;
    slot.outbound = udp.outbound_to(connection_module.endpoint_of(self, server));
    const operation: rotor.Operation = .{
        .user_data = undefined,
        .kind = .{ .send_to = .{
            .socket = connection.descriptor.?,
            .buffer = .{ .bytes = slot.bytes[0..connection.made] },
            .to = &slot.outbound,
        } },
    };
    if (operations.submit(self, connection_module.origin_of(self, .quic_send, server), operation) == null) return;
    slot.is_borrowed = true;
    connection.made = 0;
}

// The timer (request rule 11).

/// The soonest transport deadline of every open connection, or null for none.
pub fn next_deadline(self: anytype) ?u64 {
    if (comptime !@TypeOf(self.*).Quic.enabled) return null;
    var soonest: ?u64 = null;
    for (self.quic.connections[0..]) |*connection| {
        if (connection.state == .closed) continue;
        const due = connection.transport.deadline() orelse continue;
        soonest = if (soonest) |earlier| @min(earlier, due) else due;
    }
    return soonest;
}

// The engine going away, or taking a new configuration.

/// Ends every connection's receive, so the loop can be drained (rotor decision 5, rule 7). The
/// sockets stay open until `close_all`, which runs after the drain.
pub fn cancel_all(self: anytype) void {
    if (comptime !@TypeOf(self.*).Quic.enabled) return;
    for (self.quic.connections[0..]) |*connection| {
        if (connection.receive) |handle| self.loop.cancel(handle);
        connection.receive = null;
    }
}

/// Closes every connection's socket, whatever it was doing: the engine is going away, or taking
/// a new configuration with nothing in flight.
pub fn close_all(self: anytype) void {
    if (comptime !@TypeOf(self.*).Quic.enabled) return;
    for (self.quic.connections[0..]) |*connection| {
        if (connection.descriptor) |descriptor| rotor.sync.close_now(descriptor);
        connection.restart();
        connection.queue_len = 0;
    }
}
