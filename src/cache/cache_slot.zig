//! One entry's header, and the scratch a hit reads an entry into (docs/design.md §16 decision 69,
//! §18). Both are parts of the caller's buffer, which `cache_storage.zig` cuts, and neither is on
//! the surface.
const core = @import("core");
const wire = @import("wire");
const Name = core.Name;
const Kind = core.Kind;
const cache = @import("cache.zig");
const Outcome = cache.Outcome;
const Links = @import("cache_chain.zig").Links;
const cache_chunks = @import("cache_chunks.zig");
const cache_failure = @import("cache_failure.zig");

/// One entry's header: its place in the order and the key index, its scalars, and where its octets
/// are in the pool. The octets hold the key name, the answers and the chain (`cache_encode.zig`).
pub const Slot = struct {
    expires_ns: u64,
    hash: u32,
    /// The entry's first chunk.
    first: u32,
    /// The entry's length in octets, which `limits.entry_bytes_max` bounds.
    entry_bytes: u16,
    links: Links,
    kind: Kind,
    outcome: Outcome,
    /// The error of a `failed` entry, and how often its time was doubled (§16 decision 60).
    kept: cache_failure.Kept,
    /// Whether the servers said they validated what the entry holds (docs/design.md §25, Stage A
    /// rule 5): an answer's or a negative's, and `unchecked` for a failure.
    security: core.Security,
    absolute: bool,
    /// Whether a CNAME chain reached the answers, so that the entry's octets hold the chain's end
    /// and its links (docs/design.md §5, §17 questions 13 and 122).
    aliased: bool,
    visited: bool,
    occupied: bool,

    pub const empty: Slot = .{
        .expires_ns = 0,
        .hash = 0,
        .first = cache_chunks.none,
        .entry_bytes = 0,
        .links = .{},
        .kind = .a,
        .outcome = .answered,
        .kept = .{},
        .security = .unchecked,
        .absolute = false,
        .aliased = false,
        .visited = false,
        .occupied = false,
    };
};

/// What a hit reads an entry into, typed, so a `Hit` points at whole values as it did when a slot
/// held them. One for the cache: a hit's pointers stay valid until the next call on the cache.
pub const Scratch = struct {
    answers: wire.Answers,
    name: Name,
    canonical: Name,
    aliases: core.Aliases,

    pub const empty: Scratch = .{
        .answers = wire.Answers.init(.a),
        .name = Name.root,
        .canonical = Name.root,
        .aliases = .{},
    };
};
