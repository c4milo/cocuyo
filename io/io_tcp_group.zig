//! The chunks a TCP connection reads into: a group of its own, because a datagram group carries
//! rotor's prefix before every payload and a stream has no peer to name. Split out of
//! `io_tcp.zig`.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const constants = @import("constants.zig");
const limits = @import("limits.zig");

/// A group of `buffers` chunks, in the caller's memory.
pub fn Group(comptime buffers: u16) type {
    return struct {
        const Self = @This();

        const needed = rotor.buffers.group_bytes(buffers, limits.tcp_chunk_bytes_max);
        const alignment = rotor.buffers.group_alignment;

        /// One alignment more than the group needs, and no alignment claimed for it, for the
        /// reason the datagram group's own `memory` gives: the loader keeps page alignment and
        /// nothing more, and a type that claims more hands the optimizer a false premise.
        memory: [needed + alignment]u8,
        /// The id the loop reserved for the group at `provide` (rotor decision 29).
        id: rotor.BufferGroup,
        /// Whether the loop holds `memory`.
        provided: bool,

        comptime {
            assert(@alignOf(Self) <= limits.storage_alignment_max);
        }

        pub fn ring(self: *Self) []align(alignment) u8 {
            const from = @intFromPtr(&self.memory);
            const at = std.mem.alignForward(usize, from, alignment);
            assert(at - from < alignment);
            return @alignCast(self.memory[at - from ..][0..needed]);
        }

        /// Reserves the group's id on the loop and gives the loop its chunks, as the datagram
        /// group does (`io_udp.zig`).
        pub fn provide(self: *Self, loop: anytype) error{ReceiveFailed}!void {
            const memory = ring(self);
            assert(@intFromPtr(memory.ptr) % alignment == 0);
            self.id = loop.reserve_buffer_group() catch return error.ReceiveFailed;
            loop.provide_buffers(self.id, memory, buffers, limits.tcp_chunk_bytes_max) catch
                return error.ReceiveFailed;
            self.provided = true;
        }

        /// Takes the memory back from the loop, where the loop holds it.
        pub fn release(self: *Self, loop: anytype) void {
            if (!self.provided) return;
            loop.release_buffers(self.id);
            self.provided = false;
        }
    };
}
