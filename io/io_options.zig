//! What a caller chooses about an engine when it compiles: its sizes, its loop and the types of its
//! encrypted transports. Split out of `io.zig`, which exports it.
const constants = @import("constants.zig");
const limits = @import("limits.zig");
const attached = @import("io_attached.zig");
const tls = @import("io_tls.zig");
const quic = @import("io_request.zig");
const channel = @import("io_channel.zig");

pub const Options = struct {
    lookups: u16 = constants.lookups_default,
    tag: u16 = constants.tag_default,
    /// Who hands the engine its events: the program, from a loop of its own, or the program's
    /// reactor, which the engine is attached to (docs/design.md §16 decision 70).
    reactor: attached.Kind = .hosted,
    group_buffers: u16 = constants.group_buffers_default,
    /// The TCP connections held at once, and the chunk buffers they read into. None suits an
    /// engine that speaks DoQ alone, which asks for no stream (docs/design.md §24).
    tcp_connections: u16 = constants.tcp_connections_default,
    tcp_group_buffers: u16 = constants.tcp_group_buffers_default,
    /// The request slots over DoH and DoQ: one pool for the current request of each lookup and
    /// the request of each earlier try it keeps open. Null is 2 × `lookups`, and fewer than
    /// `lookups` is refused (docs/design.md §24, request rule 3).
    requests: ?u16 = null,
    /// The longest message one connection can assemble (RFC 7766 §8).
    tcp_message_bytes: u32 = limits.tcp_message_bytes_max,
    /// The TLS session type of docs/design.md §21, the session interface: chapulin's when the
    /// build links it, the twin's in its tests, and `tls.None`, which refuses a TLS configuration.
    tls: type = tls.None,
    /// The QUIC connection type of docs/design.md §24, the request interface: colibri's over
    /// chapulin's QUIC object when the build links them, the twin's in its tests, and
    /// `quic.None`, which refuses a DoQ configuration. A DoQ answer is read into one buffer of
    /// `tcp_message_bytes` and a prefix, since a DoQ stream holds what a TCP connection holds
    /// (RFC 9250 §4.2).
    quic: type = quic.None,
    /// The channel type of docs/design.md §24, DoH over colibri's client: colibri's
    /// `client.Channel` under `cocuyo_doh` when the build links it, the twin's in its tests, and
    /// `channel.None`, which refuses a DoH configuration (decision 33).
    doh: type = channel.None,
};
