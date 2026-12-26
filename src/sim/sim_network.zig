//! The virtual network under the twin's loop: sockets, the datagrams and stream bytes waiting to
//! be delivered, and the scripted servers they go to (docs/design.md §19 step 13). One per
//! thread: rotor's `sync` calls take no loop, so the twin's cannot either, and a thread's loop and
//! its `sync` calls reach the thread's own network. A thread per core shares nothing (§24), so a
//! twin on each thread is a kernel of its own, and `Loop.init` resets the thread's.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const types = @import("sim_types.zig");
const server = @import("sim_server.zig");
const tls_module = @import("sim_tls.zig");
const quic_module = @import("sim_quic.zig");
const Address = types.Address;
const Descriptor = types.Descriptor;

pub const SocketKind = enum { datagram, stream };

/// A multishot receive registered on a socket: the slot it belongs to and the group it reads
/// into. The twin delivers into groups alone, which is how the engine reads.
pub const Receiver = struct { slot: u32, user_data: u64, group: u16, multishot: bool };

pub const Socket = struct {
    open: bool = false,
    kind: SocketKind = .datagram,
    family: Address.Family = .ipv4,
    local: Address = Address.ipv4(constants.client_address, 0),
    /// A stream socket's connection once connected.
    connection: ?u8 = null,
    receiver: ?Receiver = null,
    /// The deliveries the receiver made, which `Network.multishot_deliveries_max` bounds.
    deliveries: u32 = 0,
    /// What the kernel gave each of its buffers, or zero for whatever it starts with.
    receive_buffer_bytes: u32 = 0,
    send_buffer_bytes: u32 = 0,
};

/// A datagram on its way to a socket.
pub const PendingDatagram = struct {
    live: bool = false,
    socket: Descriptor = 0,
    from: Address = Address.ipv4(constants.client_address, 0),
    due_ns: u64 = 0,
    len: u16 = 0,
    bytes: [limits.datagram_bytes_max]u8 = undefined,
};

/// A stream connection to a scripted server: what the client sent and has not finished a
/// frame of, and what the server answered that the client has not read.
pub const Connection = struct {
    open: bool = false,
    socket: Descriptor = 0,
    server: u8 = 0,
    peer: Address = Address.ipv4(constants.client_address, 0),
    partial: [core.constants.tcp_prefix_bytes + limits.datagram_bytes_max]u8 = undefined,
    partial_len: usize = 0,
    inbound: [limits.stream_bytes_max]u8 = undefined,
    inbound_len: usize = 0,
    /// When the bytes queued may be read: the last reply's delay.
    available_at_ns: u64 = 0,
    /// The server side of the twin's TLS, on a connection to the TLS port (sim_tls.zig).
    tls: ?tls_module.Peer = null,
    /// Whether it carries the twin's QUIC in frames, on a connection to the HTTPS port
    /// (sim_quic_stream.zig): a channel's TCP link, as the twin runs it.
    request: bool = false,
    /// Whether the peer stopped reading and keeps its side open. A send to it takes nothing, and
    /// its event comes only at its cancel (docs/design.md §16 decision 49).
    stalled: bool = false,
};

/// What a stream to a scripted server carries, by the port it went to.
pub const ConnectionKind = enum { plain, tls, request };

/// The server side of one of the twin's QUIC connections: the client's socket it answers, and
/// the scripted server it is (sim_quic.zig).
pub const QuicPeer = struct {
    open: bool = false,
    socket: Descriptor = 0,
    server: u8 = 0,
    peer: quic_module.Peer = .{},
};

/// A server a test puts on a scripted server's QUIC port in place of the twin's QUIC
/// (docs/design.md §24, colibri over the twin): it is handed every datagram sent there, and woken
/// at its own deadline, and it answers with `Network.reply`. The twin is in `src/`, which depends
/// on nothing, so a test in `io/` brings colibri's server this way.
pub const Responder = struct {
    context: *anyopaque,
    on_receive: *const fn (context: *anyopaque, socket: Descriptor, bytes: []const u8, now_ns: u64) void,
    deadline: *const fn (context: *anyopaque) ?u64,
    expire: *const fn (context: *anyopaque, now_ns: u64) void,
};

/// A server a test puts on a scripted server's HTTPS port in place of the twin's QUIC over TCP
/// (docs/design.md §24, DoH over colibri's client): it is told of each connection there as it
/// opens, which may be on a socket an earlier one used, handed every octet a connection sends, and
/// answers with `Network.write_stream`. A test in `io/` brings colibri's server this way.
pub const StreamResponder = struct {
    context: *anyopaque,
    opened: *const fn (context: *anyopaque, socket: Descriptor) void,
    on_receive: *const fn (context: *anyopaque, socket: Descriptor, bytes: []const u8, now_ns: u64) void,
};

pub const Network = struct {
    sockets: [limits.sockets_max]Socket = @splat(.{}),
    next_port: u16 = constants.client_port_first,
    scripts: [limits.servers_max]server.Script = @splat(.{}),
    server_count: u8 = 0,
    datagrams: [limits.datagrams_pending_max]PendingDatagram = @splat(.{}),
    connections: [limits.connections_max]Connection = @splat(.{}),
    quic_peers: [limits.connections_max]QuicPeer = @splat(.{}),
    /// A responder on each scripted server's QUIC port, or null for the twin's QUIC.
    responders: [limits.servers_max]?Responder = @splat(null),
    /// A responder on each scripted server's HTTPS port, or null for the twin's QUIC over TCP.
    stream_responders: [limits.servers_max]?StreamResponder = @splat(null),
    /// Whether every socket open fails, as it does when a process has no descriptor left: set
    /// by a caller driving the twin in manual mode (tools/spec_replay/).
    refuse_open: bool = false,
    /// The delivery a multishot receive ends on, or null for none: its last event carries the
    /// bytes and says no more. rotor's io_uring backend can end one this way, after 32 datagrams,
    /// as rotor's maintainers said and cocuyo did not measure. A test sets it to drive that end.
    multishot_deliveries_max: ?u32 = null,
    /// The fatal alerts each scripted server received from a client over TLS, which a test reads.
    alerts_received: [limits.servers_max]u32 = @splat(0),

    pub fn reset(self: *Network) void {
        self.* = .{};
    }

    /// The address of scripted server `index`: the documentation range, one octet a server.
    pub fn server_address(index: u8) Address {
        assert(index < limits.servers_max);
        return Address.ipv4(constants.server_prefix ++ [_]u8{constants.server_octet_first + index}, constants.server_port);
    }

    /// Where scripted server `index` speaks QUIC from: its address, on its QUIC port.
    pub fn server_quic_address(index: u8) Address {
        var address = server_address(index);
        address.port = constants.server_quic_port;
        return address;
    }

    /// A datagram from server `index`'s QUIC port to `descriptor`, due at `due_ns`. False when the
    /// network holds as many as it can, or the datagram is longer than one holds: a drop.
    pub fn reply(self: *Network, descriptor: Descriptor, index: u8, bytes: []const u8, due_ns: u64) bool {
        const pending = self.queue_datagram() orelse return false;
        if (bytes.len > pending.bytes.len) {
            pending.live = false;
            return false;
        }
        pending.socket = descriptor;
        pending.from = server_quic_address(index);
        pending.due_ns = due_ns;
        pending.len = @intCast(bytes.len);
        @memcpy(pending.bytes[0..bytes.len], bytes);
        return true;
    }

    /// Octets from a scripted server on the TCP connection of the client's socket `descriptor`,
    /// readable from `due_ns`. False when the connection is gone, or holds as much as it can.
    pub fn write_stream(self: *Network, descriptor: Descriptor, bytes: []const u8, due_ns: u64) bool {
        const index = self.socket(descriptor).connection orelse return false;
        const stream = &self.connections[index];
        if (!stream.open or stream.inbound.len - stream.inbound_len < bytes.len) return false;
        @memcpy(stream.inbound[stream.inbound_len..][0..bytes.len], bytes);
        stream.inbound_len += bytes.len;
        stream.available_at_ns = @max(stream.available_at_ns, due_ns);
        return true;
    }

    /// The peer of the TCP connection of the client's socket `descriptor` stops reading, and
    /// keeps its side open. Each send from then on waits for its cancel.
    pub fn stall(self: *Network, descriptor: Descriptor) void {
        const index = self.socket(descriptor).connection.?;
        const stream = &self.connections[index];
        assert(stream.open);
        assert(!stream.stalled);
        stream.stalled = true;
    }

    /// Which scripted server an address names, or null for anywhere else: a datagram there is
    /// sent into the void, and a connection there is refused.
    pub fn server_of(self: *const Network, address: *const Address) ?u8 {
        if (address.family != .ipv4) return null;
        const ports = [_]u16{ constants.server_port, constants.server_tcp_port, constants.server_tls_port, constants.server_https_port };
        if (std.mem.indexOfScalar(u16, &ports, address.port) == null) return null;
        if (!std.mem.eql(u8, address.bytes[0..constants.server_prefix.len], &constants.server_prefix)) return null;
        const octet = address.bytes[constants.server_prefix.len];
        if (octet < constants.server_octet_first) return null;
        const index = octet - constants.server_octet_first;
        if (index >= self.server_count) return null;
        return @intCast(index);
    }

    pub fn socket(self: *Network, descriptor: Descriptor) *Socket {
        assert(descriptor >= 0);
        assert(descriptor < limits.sockets_max);
        const entry = &self.sockets[@intCast(descriptor)];
        assert(entry.open);
        return entry;
    }

    fn open(self: *Network, kind: SocketKind, family: Address.Family) SocketError!Descriptor {
        if (self.refuse_open) return error.DescriptorLimit;
        for (&self.sockets, 0..) |*entry, index| {
            if (entry.open) continue;
            entry.* = .{ .open = true, .kind = kind, .family = family };
            entry.local = Address.ipv4(constants.client_address, 0);
            return @intCast(index);
        }
        return error.DescriptorLimit;
    }

    pub fn assign_port_public(self: *Network) u16 {
        return self.assign_port();
    }

    fn assign_port(self: *Network) u16 {
        const port = self.next_port;
        self.next_port +%= 1;
        if (self.next_port == 0) self.next_port = constants.client_port_first;
        return port;
    }

    /// A datagram on its way: the slot it lands in, or null when the queue is full, which is a
    /// drop.
    pub fn queue_datagram(self: *Network) ?*PendingDatagram {
        for (&self.datagrams) |*entry| {
            if (!entry.live) {
                entry.live = true;
                return entry;
            }
        }
        return null;
    }

    pub fn open_connection(self: *Network, descriptor: Descriptor, server_index: u8, kind: ConnectionKind) ?u8 {
        for (&self.connections, 0..) |*entry, index| {
            if (entry.open) continue;
            entry.* = .{
                .open = true,
                .socket = descriptor,
                .server = server_index,
                .peer = server_address(server_index),
                .tls = if (kind == .tls) .{} else null,
                .request = kind == .request,
            };
            return @intCast(index);
        }
        return null;
    }

    /// The server side of the QUIC connection from `descriptor` to server `server_index`, opened
    /// when the first datagram comes. Null when every one is taken, which drops the datagram.
    pub fn quic_peer(self: *Network, descriptor: Descriptor, server_index: u8) ?*QuicPeer {
        for (&self.quic_peers) |*entry| {
            if (entry.open and entry.socket == descriptor and entry.server == server_index) return entry;
        }
        for (&self.quic_peers) |*entry| {
            if (entry.open) continue;
            entry.* = .{ .open = true, .socket = descriptor, .server = server_index };
            return entry;
        }
        return null;
    }

    pub fn connection(self: *Network, index: u8) *Connection {
        assert(index < limits.connections_max);
        assert(self.connections[index].open);
        return &self.connections[index];
    }

    pub fn close(self: *Network, descriptor: Descriptor) void {
        const entry = self.socket(descriptor);
        assert(entry.receiver == null);
        if (entry.connection) |index| self.connections[index].open = false;
        for (&self.quic_peers) |*peer| {
            if (peer.open and peer.socket == descriptor) peer.open = false;
        }
        for (&self.datagrams) |*pending| {
            if (pending.live and pending.socket == descriptor) pending.live = false;
        }
        entry.* = .{};
    }
};

/// The network of this thread.
pub threadlocal var network: Network = .{};

// The `sync` calls rotor's surface names, over the network above.

pub const SocketError = error{ AddressFamilyUnsupported, DescriptorLimit, SystemResources, Unexpected };
pub const ListenError = error{ AddressInUse, AddressNotAvailable, AccessDenied, Unexpected } || SocketError;
pub const AddressError = error{ NotSocket, Unexpected };
pub const OptionError = error{ NotSocket, Unexpected };

pub const DatagramOptions = struct {
    control: bool = true,
    dont_fragment: bool = true,
};

pub const ListenOptions = struct { backlog: u16 = 16, reuse_port: bool = false };

pub fn open_datagram(family: Address.Family, bind_to: ?*const Address, options: DatagramOptions) ListenError!Descriptor {
    _ = options;
    const descriptor = try network.open(.datagram, family);
    const entry = network.socket(descriptor);
    if (bind_to) |address| {
        assert(address.family == family);
        entry.local = address.*;
    }
    if (entry.local.port == 0) entry.local.port = network.assign_port();
    return descriptor;
}

pub fn open_socket(family: Address.Family) SocketError!Descriptor {
    return network.open(.stream, family);
}

pub fn close_now(descriptor: Descriptor) void {
    network.close(descriptor);
}

pub fn local_address(descriptor: Descriptor) AddressError!Address {
    return network.socket(descriptor).local;
}

/// Which of a socket's two kernel buffers `set_buffer_bytes` sizes.
pub const SocketBuffer = enum { receive, send };

pub const BufferError = OptionError || error{SizeRefused};

/// Asks for `bytes` of buffer and answers what was set, which is rarely the request: this grants
/// what it is asked for up to `socket_buffer_bytes_granted_max` and caps above it, which is the
/// shape rotor measured on macOS. The size is remembered so a test can read it back.
pub fn set_buffer_bytes(descriptor: Descriptor, which: SocketBuffer, bytes: u32) BufferError!u32 {
    assert(bytes >= 1);
    assert(bytes <= limits.socket_buffer_bytes_max);
    const entry = network.socket(descriptor);
    if (bytes > limits.socket_buffer_bytes_asked_max) return error.SizeRefused;
    const granted = @min(bytes, limits.socket_buffer_bytes_granted_max);
    switch (which) {
        .receive => entry.receive_buffer_bytes = granted,
        .send => entry.send_buffer_bytes = granted,
    }
    return granted;
}

pub fn set_no_delay(descriptor: Descriptor, enabled: bool) OptionError!void {
    _ = network.socket(descriptor);
    _ = enabled;
}

pub fn prepare_accepted(descriptor: Descriptor) OptionError!void {
    _ = network.socket(descriptor);
}

pub fn set_option(descriptor: Descriptor, level: i32, name: u32, enabled: bool) OptionError!void {
    _ = network.socket(descriptor);
    _ = level;
    _ = name;
    _ = enabled;
}

/// The twin listens for nobody: the engine is a client.
pub fn listen(address: *const Address, options: ListenOptions) ListenError!Descriptor {
    _ = address;
    _ = options;
    return error.Unexpected;
}

// Tests.

const testing = std.testing;

test "a datagram socket opens with a port of its own, and closes" {
    network.reset();
    const bound = try open_datagram(.ipv4, null, .{});
    errdefer close_now(bound);
    const address = try local_address(bound);
    try testing.expectEqual(@as(u16, constants.client_port_first), address.port);
    const chosen = Address.ipv4(.{ 10, 0, 0, 1 }, 5000);
    const second = try open_datagram(.ipv4, &chosen, .{});
    errdefer close_now(second);
    try testing.expectEqual(@as(u16, 5000), (try local_address(second)).port);
    close_now(bound);
    close_now(second);
    try testing.expect(!network.sockets[0].open);
}

test "the scripted servers sit at the documentation range, in order" {
    network.reset();
    network.server_count = 2;
    try testing.expectEqual(@as(?u8, 0), network.server_of(&Network.server_address(0)));
    try testing.expectEqual(@as(?u8, 1), network.server_of(&Network.server_address(1)));
    try testing.expectEqual(@as(?u8, null), network.server_of(&Network.server_address(2)));
    try testing.expectEqual(@as(?u8, null), network.server_of(&Address.ipv4(.{ 10, 0, 0, 1 }, 53)));
    // A server also accepts streams on a port of its own, so a `Server.tcp_port` is a thing a
    // test can set; any other port is nobody's.
    try testing.expectEqual(@as(?u8, 0), network.server_of(&Address.ipv4(.{ 192, 0, 2, 53 }, constants.server_tcp_port)));
    try testing.expectEqual(@as(?u8, null), network.server_of(&Address.ipv4(.{ 192, 0, 2, 53 }, 1053)));
}

test "the twin opens 64 sockets, and refuses the 65th" {
    network.reset();
    for (0..limits.sockets_max) |_| _ = try open_socket(.ipv4);
    try testing.expectError(error.DescriptorLimit, open_socket(.ipv4));
}

test "the twin holds 256 datagrams on their way, and drops the 257th" {
    network.reset();
    for (0..limits.datagrams_pending_max) |_| try testing.expect(network.reply(0, 0, "x", 0));
    try testing.expect(!network.reply(0, 0, "x", 0));
}

test "the twin holds 16 connections and 16 QUIC peers, and refuses the 17th of each" {
    network.reset();
    for (0..limits.connections_max) |index| {
        try testing.expect(network.open_connection(@intCast(index), 0, .plain) != null);
        try testing.expect(network.quic_peer(@intCast(index), 0) != null);
    }
    try testing.expectEqual(@as(?u8, null), network.open_connection(limits.connections_max, 0, .plain));
    try testing.expectEqual(@as(?*QuicPeer, null), network.quic_peer(limits.connections_max, 0));
}

test "a stream holds 16384 octets the client has not read, and refuses one more" {
    network.reset();
    const descriptor = try open_socket(.ipv4);
    defer close_now(descriptor);
    network.socket(descriptor).connection = network.open_connection(descriptor, 0, .plain);
    const octets: [limits.stream_bytes_max]u8 = @splat(0);
    try testing.expect(network.write_stream(descriptor, &octets, 0));
    try testing.expect(!network.write_stream(descriptor, octets[0..1], 0));
}
