//! The streams of one of `cocuyo_quic`'s connections (docs/design.md §24, colibri under the request
//! interface). colibri reads a request's bytes through a stream provider at every send that
//! carries them, retransmissions included, until the server has them all or the stream is reset,
//! so each request is copied here and kept that long, whatever the engine's slot does meanwhile.
//! An answer and a reset are read off each stream's state, and told once. A stream the engine
//! cancelled is read to its end, or past the server's reset, and tells nobody: colibri frees its
//! place in the table only once both of its halves have ended.
const std = @import("std");
const assert = std.debug.assert;
const cocuyo = @import("cocuyo");
const quic = @import("colibri").quic;
const constants = @import("io_quic_constants.zig");

const StreamId = quic.StreamId;

/// What a stream said: its answer, `len` octets long, which the call copied as far as `out` held,
/// or its reset.
pub const StreamResult = union(enum) { answered: struct { stream: u64, len: usize }, reset: u64 };

/// One request's stream: its bytes, kept while colibri may read them, and what it has told. A DoQ
/// request is a query and its prefix.
pub fn Slot(comptime bytes_max: usize) type {
    return struct {
        live: bool = false,
        id: u64 = 0,
        len: u16 = 0,
        bytes: [bytes_max]u8 = undefined,
        /// The stream's end was read, which the engine received unless it cancelled the stream: it is
        /// nobody's to tell.
        reported: bool = false,
        cancelled: bool = false,
        /// colibri reads its bytes no more: the server has them all, or the stream was reset.
        sent: bool = false,
    };
}

pub fn Streams(comptime capacity: u16, comptime bytes_max: usize) type {
    return struct {
        const Self = @This();

        slots: [capacity]Slot(bytes_max) = @splat(.{}),

        /// The provider colibri reads each request's bytes through.
        pub fn provider(self: *Self) quic.StreamProvider {
            return .{ .context = self, .vtable = &vtable };
        }

        const vtable: quic.StreamProvider.VTable = .{ .read = read_bytes };

        fn read_bytes(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
            const self: *Self = @ptrCast(@alignCast(context));
            return provide(&self.slots, stream_id, offset, output);
        }

        pub fn open(self: *Self, connection: *quic.Connection, bytes: []const u8) error{Failed}!?u64 {
            return open_stream(&self.slots, connection, bytes);
        }

        pub fn cancel(self: *Self, connection: *quic.Connection, stream_id: u64) void {
            cancel_stream(&self.slots, connection, stream_id);
        }

        pub fn next(self: *Self, connection: *quic.Connection, out: []u8) ?StreamResult {
            return next_result(&self.slots, connection, out);
        }
    };
}

/// The octets of stream `stream_id`'s request from `offset`, as many as fit.
fn provide(slots: anytype, stream_id: u64, offset: u64, output: []u8) usize {
    const slot = slot_of(slots, stream_id) orelse return 0;
    if (offset >= slot.len) return 0;
    const left = slot.bytes[@intCast(offset)..slot.len];
    const written = @min(left.len, output.len);
    @memcpy(output[0..written], left[0..written]);
    return written;
}

fn slot_of(slots: anytype, stream_id: u64) ?*std.meta.Elem(@TypeOf(slots)) {
    for (slots) |*slot| {
        if (slot.live and slot.id == stream_id) return slot;
    }
    return null;
}

/// A new stream carrying `bytes`, then FIN (RFC 9250 §4.2). Null when every slot is taken, or the
/// server's stream credit or colibri's table has no space for one yet.
fn open_stream(slots: anytype, connection: *quic.Connection, bytes: []const u8) error{Failed}!?u64 {
    assert(bytes.len <= cocuyo.limits.query_bytes_max);
    const slot = for (slots) |*slot| {
        if (!slot.live) break slot;
    } else return null;
    const id = connection.open_stream(.bidirectional) catch |err| switch (err) {
        error.StreamLimitReached, error.Full => return null,
        error.IdentifiersExhausted => return error.Failed,
    };
    slot.* = .{ .live = true, .id = id.value, .len = @intCast(bytes.len) };
    @memcpy(slot.bytes[0..bytes.len], bytes);
    connection.supply(id, bytes.len, true) catch return error.Failed;
    return id.value;
}

/// STOP_SENDING and a reset, with DOQ_REQUEST_CANCELLED (RFC 9250 §4.3.1). A half that has ended
/// already refuses its frame, which changes nothing.
fn cancel_stream(slots: anytype, connection: *quic.Connection, stream_id: u64) void {
    const slot = slot_of(slots, stream_id) orelse return;
    const id: StreamId = .{ .value = stream_id };
    slot.cancelled = true;
    connection.stop_sending(id, constants.doq_request_cancelled) catch {};
    connection.reset_stream(id, constants.doq_request_cancelled) catch {};
    slot.sent = true;
}

/// The first stream that has something to tell: an answer whole, or a reset. Cancelled streams are
/// drained on the way.
fn next_result(slots: anytype, connection: *quic.Connection, out: []u8) ?StreamResult {
    for (slots) |*slot| {
        if (!slot.live) continue;
        const result = read_result(connection, slot, out);
        release_if_read(slot);
        if (result) |reported| return reported;
    }
    return null;
}

/// Over DoQ a slot is freed once its stream's receiving half has been read to its end, or past
/// the server's reset, and colibri reads its bytes no more. A cancelled stream keeps its slot until
/// then, or nothing reads what the server sent on it, and colibri keeps its place in the table.
fn release_if_read(slot: anytype) void {
    if (slot.reported and slot.sent) slot.live = false;
}

fn release_if_done(slot: anytype) void {
    if ((slot.reported or slot.cancelled) and slot.sent) slot.live = false;
}

fn read_result(connection: *quic.Connection, slot: anytype, out: []u8) ?StreamResult {
    const id: StreamId = .{ .value = slot.id };
    const stream = switch (connection.streams.lookup(id)) {
        .live => |stream| stream,
        // Both halves ended, which a stream the engine was not told of cannot do.
        .closed, .unopened => {
            slot.sent = true;
            const was_reported = slot.reported or slot.cancelled;
            slot.reported = true;
            return if (was_reported) null else .{ .reset = slot.id };
        },
    };
    switch (stream.sending.state) {
        .data_recvd, .reset_sent, .reset_recvd => slot.sent = true,
        else => {},
    }
    if (slot.reported) return null;
    return switch (stream.receiving.state) {
        .data_recvd => answer(connection, slot, stream.receiving.final_size.?, out),
        .reset_recvd => ended(connection, slot),
        else => null,
    };
}

/// The whole answer, copied as far as `out` holds, which ends the stream's receiving half (RFC 9000
/// §3.2, "Data Read"). An answer longer than `out` fails the engine's connection, so what is past
/// it is never read.
fn answer(connection: *quic.Connection, slot: anytype, final_size: u64, out: []u8) ?StreamResult {
    assert(out.len >= 1);
    const id: StreamId = .{ .value = slot.id };
    const window = out[0..@intCast(@min(out.len, @max(final_size, 1)))];
    _ = connection.read(id, window) catch return ended(connection, slot);
    slot.reported = true;
    if (slot.cancelled) return null;
    return .{ .answered = .{ .stream = slot.id, .len = @intCast(final_size) } };
}

/// The server reset the stream: one read reports it, which ends the receiving half (RFC 9000
/// §3.2, "Reset Read").
fn ended(connection: *quic.Connection, slot: anytype) ?StreamResult {
    var nothing: [1]u8 = undefined;
    _ = connection.read(.{ .value = slot.id }, &nothing) catch {};
    slot.reported = true;
    if (slot.cancelled) return null;
    return .{ .reset = slot.id };
}
