//! The cache above the resolver (docs/design.md §18): a caller-sized table of answers keyed by the
//! folded name and the type, evicted by SIEVE with the expiry folded into the hand.
//!
//! It imports `core` and `wire` and never the state machine: a caller asks the cache, starts a
//! lookup on a miss, and puts the answer in when the lookup ends. Like everything else here it
//! owns no memory and reads no clock: the buffer it is built over is the caller's, `now_ns` comes
//! in on every call, and the hash is keyed by the caller's seed so that a peer choosing the names a
//! process resolves cannot choose where they land.
//!
//! An entry takes the octets it uses and no more: a header of 32 octets, and its key, its answers
//! and its chain in chunks of a pool (§16 decision 69).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const wire = @import("wire");
const Name = core.Name;
const Kind = core.Kind;
const Question = core.Question;
const Error = core.Error;
pub const constants = @import("constants.zig");
pub const limits = @import("limits.zig");
const cache_keys = @import("cache_keys.zig");
const cache_entry = @import("cache_entry.zig");
const cache_chain = @import("cache_chain.zig");
const cache_sweep = @import("cache_sweep.zig");
const cache_failure = @import("cache_failure.zig");
const cache_chunks = @import("cache_chunks.zig");
const cache_encode = @import("cache_encode.zig");
pub const resolution_failure = cache_failure.resolution_failure;
pub const failure_seconds_min_valid = cache_failure.failure_seconds_min_valid;

pub const Links = cache_chain.Links;
pub const none = cache_chain.none;

const cache_slot = @import("cache_slot.zig");
const cache_storage = @import("cache_storage.zig");
const Slot = cache_slot.Slot;
const Key = cache_keys.Key;
/// Whether `Cache.init` takes a buffer of this many octets. The engine asserts it of the memory it
/// is handed before it changes anything (docs/design.md §19 step 13). No consumer names it.
pub const memory_valid = cache_storage.memory_valid;

/// What an entry remembers: records, one of the two negative answers RFC 2308 caches, or a
/// resolution failure (RFC 9520 §3.2, docs/design.md §16 decision 60).
pub const Outcome = enum { answered, name_not_found, no_data, failed };

/// What a `get` returns. The pointers are into the cache's scratch, which the hit read the entry
/// into, and stay valid until the next call on the cache.
pub const Hit = struct {
    outcome: Outcome,
    /// The answers as they were put, but for their own TTL, which is the life the entry was
    /// given: theirs, or `ttl_seconds_max` when that is less. Each record keeps the TTL it came
    /// with; a lookup the cache answers lowers every one by that life less `ttl_seconds`.
    answers: *const wire.Answers,
    name: *const Name,
    /// The end of the CNAME chain, when the answers were reached through one.
    canonical_name: ?*const Name,
    /// The links that reached `canonical_name`: none when no chain did.
    aliases: *const core.Aliases,
    /// What is left, not what was put: the expiry less `now_ns`, rounded down to a second.
    ttl_seconds: u32,
    /// The error the caller ends its lookup with, on a `failed` entry alone, and sends no query.
    failure: ?Error,
    /// What the entry was put with: a hit reports it as the lookup that went out did.
    security: core.Security,
};

/// The CNAME chain that reached an entry: its end, and the links on the way (docs/design.md §5).
pub const Chain = cache_encode.Entry.Chain;

pub const Cache = struct {
    slots: []Slot,
    keys: []Key,
    pool: cache_chunks.Pool,
    scratch: *cache_slot.Scratch,
    seed: u64,
    ttl_seconds_max: u32,
    /// The time the first resolution failure of a name is kept: one `failure_seconds_min_valid`
    /// takes, 5 s unless the caller sets it after `init`, from `Config.cache_failure_seconds_min`
    /// (RFC 9520 §3.2, §16 decision 60).
    failure_seconds_min: u32 = constants.failure_seconds_min_default,
    order: cache_chain.Chain(Slot) = .{},
    /// Where the hand stopped, or `none` for the oldest entry.
    hand: u16 = none,
    /// The free list, threaded through `links.newer` of the slots outside the order.
    free: u16 = none,

    /// The octets of a buffer that keeps `entries` answers, for `entries` from 1 to 16,384, and
    /// whether a count read at run time is one a cache takes (docs/design.md §18, Sizing the
    /// memory; §16 decision 69).
    pub const bytes_for = cache_storage.bytes_for;
    pub const entries_valid = cache_storage.entries_valid;

    /// Whether a cache takes `ttl_seconds_max` as its cap: 1 second to seven days. A cap of zero
    /// would keep nothing, and "Values SHOULD be capped on the order of days to weeks, with a
    /// recommended cap of 604,800 seconds (7 days)" (RFC 8767 §4). A cap read at run time is
    /// input, so its reader asks this and refuses a bad one itself; `init` asserts the same bound.
    pub fn ttl_seconds_max_valid(ttl_seconds_max: u32) bool {
        return ttl_seconds_max >= 1 and ttl_seconds_max <= core.limits.cache_ttl_seconds_max;
    }

    /// A cache over `memory`, which holds `bytes_for(n)` octets for some `n` that `entries_valid`
    /// takes, at any alignment. The cache keeps `n` answers at most, and fewer when its answers are
    /// large. `memory` needs no value first and must stay valid and where it is while the cache
    /// lives. `ttl_seconds_max` caps every TTL put, the way c-ares's `qcache_max_ttl` does, and is
    /// a cap `ttl_seconds_max_valid` takes.
    pub fn init(memory: []u8, seed: u64, ttl_seconds_max: u32) Cache {
        assert(memory_valid(memory.len));
        assert(ttl_seconds_max_valid(ttl_seconds_max));
        const parts = cache_storage.cut(memory);
        parts.scratch.* = .empty;
        var self: Cache = .{
            .slots = parts.slots,
            .keys = parts.keys,
            .pool = cache_chunks.Pool.init(parts.chunks),
            .scratch = parts.scratch,
            .seed = seed,
            .ttl_seconds_max = ttl_seconds_max,
        };
        self.flush();
        return self;
    }

    /// Empties the table, which is what a caller does when its servers change. It writes each
    /// header and each key, and no chunk.
    pub fn flush(self: *Cache) void {
        @memset(self.keys, .{});
        self.order = .{};
        self.hand = none;
        self.free = none;
        var index: usize = self.slots.len;
        while (index > 0) {
            index -= 1;
            self.slots[index] = Slot.empty;
            cache_entry.release(self, @intCast(index));
        }
        self.pool.reset();
        assert(self.free == 0);
        assert(self.order.len == 0);
    }

    /// How many entries the cache holds: `slots_max` at most, which a `u16` holds.
    pub fn len(self: *const Cache) u16 {
        return self.order.len;
    }

    /// The entry for `question`, if the cache holds one that has not expired. A hit sets the
    /// visited bit and moves nothing. An expired entry is a miss that keeps its slot, its place
    /// and its bit: the put after the miss renews it where it stands, and the hand takes it on
    /// sight if that put never comes (docs/design.md §17 question 14). Evicted here, the put
    /// would go in as new at the newest end, which is a promotion earned by a miss.
    pub fn get(self: *Cache, question: *const Question, now_ns: u64) ?Hit {
        const index = cache_entry.find(self, question, cache_entry.hash_of(self, question)) orelse return null;
        const slot = &self.slots[index];
        assert(slot.occupied);
        if (now_ns >= slot.expires_ns) return null;
        slot.visited = true;
        const held: cache_encode.Held = .{ .kind = slot.kind, .answered = slot.outcome == .answered, .aliased = slot.aliased };
        cache_encode.read(self.pool.chunks, slot.first, slot.entry_bytes, held, self.scratch);
        return .{
            .outcome = slot.outcome,
            .answers = &self.scratch.answers,
            .name = &self.scratch.name,
            .canonical_name = if (slot.aliased) &self.scratch.canonical else null,
            .aliases = if (slot.aliased) &self.scratch.aliases else &core.Aliases.none,
            .ttl_seconds = self.remaining(slot.expires_ns, now_ns),
            .failure = if (slot.outcome == .failed) cache_failure.error_of(slot.kept.failure) else null,
            .security = slot.security,
        };
    }

    /// Remembers `answers` for `question`, with the CNAME chain that reached them, or null when
    /// none did, and what the lookup that found them knew of where they came from. A
    /// status never outlives the configuration that gave it: the engine starts a new cache at
    /// each `reinit` (docs/design.md §25, Stage A rule 5). A TTL of zero is not cached, and
    /// neither is an answer marked truncated, which may be missing records (c-ares does the same).
    /// The TTL is capped at `ttl_seconds_max`.
    pub fn put(
        self: *Cache,
        question: *const Question,
        answers: *const wire.Answers,
        chain: ?Chain,
        security: core.Security,
        now_ns: u64,
    ) void {
        assert(question.kind.queryable());
        // A possibly partial set is not cached (RFC 1035 §7.4), and a zero TTL "should not be
        // cached" (RFC 1035 §3.2.1).
        if (answers.truncated or answers.ttl_seconds == 0) return self.forget_failure(question);
        const slot = self.insert(question, .answered, answers, chain, answers.ttl_seconds, now_ns) orelse return;
        slot.security = security;
    }

    /// Remembers that `question` has no answer, for the SOA minimum a `Failure` carries
    /// (RFC 2308 §5), with the CNAME chain that reached the name with none, or null when none
    /// did. Zero, which a failure that is not a negative answer carries, is not cached.
    pub fn put_negative(
        self: *Cache,
        question: *const Question,
        outcome: Outcome,
        ttl_seconds: u32,
        chain: ?Chain,
        security: core.Security,
        now_ns: u64,
    ) void {
        assert(outcome != .answered and outcome != .failed);
        if (ttl_seconds == 0) return self.forget_failure(question);
        // No records: the entry holds none, and a hit resets the answers it reads into.
        const slot = self.insert(question, outcome, null, chain, ttl_seconds, now_ns) orelse return;
        slot.security = security;
    }

    /// Remembers that `question` ended in `err`, when `resolution_failure` says it is one
    /// (RFC 9520 §3.2). The time is `failure_seconds_min` for the first, and doubles at each
    /// failure after the entry expired, to `limits.failure_seconds_max`. A failure while the entry
    /// lives, or over a live answer or negative, changes nothing (§16 decision 60).
    pub fn put_failure(self: *Cache, question: *const Question, err: Error, now_ns: u64) void {
        assert(question.kind.queryable());
        assert(failure_seconds_min_valid(self.failure_seconds_min));
        const failure = cache_failure.failure_of(err) orelse return;
        var doublings: u4 = 0;
        if (cache_entry.find(self, question, cache_entry.hash_of(self, question))) |index| {
            const held = &self.slots[index];
            // "MUST NOT send any corresponding outgoing queries until after the cache entries
            // expire" (RFC 9520 §3.2): a lookup that ends while the entry lives was no new try.
            if (now_ns < held.expires_ns) return;
            // Only a failure after a failure doubles; an answer ended the backoff (RFC 9520 §3.2).
            if (held.outcome == .failed) doublings = cache_failure.next_doublings(self.failure_seconds_min, held.kept.doublings);
        }
        const seconds = cache_failure.seconds_for(self.failure_seconds_min, doublings);
        const slot = self.insert(question, .failed, null, null, seconds, now_ns) orelse return;
        slot.kept = .{ .failure = failure, .doublings = doublings };
        // A failure says nothing of where an answer came from.
        slot.security = .unchecked;
    }

    /// An answer the cache refuses still ends a name's backoff (RFC 9520 §3.2): its failure
    /// entry goes, and the next failure starts at `failure_seconds_min` (§16 decision 60).
    fn forget_failure(self: *Cache, question: *const Question) void {
        const index = cache_entry.find(self, question, cache_entry.hash_of(self, question)) orelse return;
        if (self.slots[index].outcome == .failed) cache_entry.evict(self, index);
    }

    fn insert(
        self: *Cache,
        question: *const Question,
        outcome: Outcome,
        answers: ?*const wire.Answers,
        chain: ?Chain,
        ttl_seconds: u32,
        now_ns: u64,
    ) ?*Slot {
        // "Values SHOULD be capped on the order of days to weeks" (RFC 8767 §4); an hour by default.
        const ttl = @min(ttl_seconds, self.ttl_seconds_max);
        assert(ttl >= 1);
        const expires_ns = now_ns + @as(u64, ttl) * constants.ns_per_s;
        const hash = cache_entry.hash_of(self, question);
        // The key is kept folded: it is what a hit hands back. It is folded here, before the
        // search: folded just before `keep` copies it out, the copy waited on the fold's stores,
        // and a put that adds an entry took 13 ns more on an M1 Pro (docs/design.md §11).
        var name = question.name;
        name.fold_case();
        // The answers keep `ttl`, the life the entry is given, as their own TTL, which is theirs or
        // the cap. A hit's `ttl_seconds` is what is left of it, so the two differ by the time the
        // entry has spent here, and that is what each record's TTL loses on a hit (RFC 1035
        // §6.1.3). Left at the answers' own, a TTL over the cap would count that time from the
        // wrong start.
        const entry: cache_encode.Entry = .{
            .name = &name,
            .kind = question.kind,
            .answers = answers,
            .ttl_seconds = ttl,
            .chain = chain,
        };
        assert((answers != null) == (outcome == .answered));
        const entry_bytes = cache_encode.bytes_of(&entry);
        const chunks = cache_chunks.chunks_of(entry_bytes);
        if (cache_entry.find(self, question, hash)) |index| {
            // Replaced in place, and the bit set: a name put twice is a name being used.
            const slot = &self.slots[index];
            if (cache_chunks.chunks_of(slot.entry_bytes) == chunks) {
                self.rewrite(slot, &entry, entry_bytes);
            } else {
                // Its own chunks go back first, and the hand passes over it while it makes space.
                self.pool.release(slot.first, cache_chunks.chunks_of(slot.entry_bytes));
                cache_sweep.make_space(self, .{ .slot = false, .chunks = chunks, .keep = index }, now_ns);
                self.keep(slot, &entry, entry_bytes);
            }
            slot.outcome = outcome;
            slot.expires_ns = expires_ns;
            slot.visited = true;
            return slot;
        }
        cache_sweep.make_space(self, .{ .slot = true, .chunks = chunks, .keep = none }, now_ns);
        const index = self.acquire();
        cache_keys.insert(self.keys, hash, index) catch {
            // A chain past the probe bound: refused, and the slot goes back.
            cache_entry.release(self, index);
            return null;
        };
        const slot = &self.slots[index];
        self.keep(slot, &entry, entry_bytes);
        slot.expires_ns = expires_ns;
        slot.hash = hash;
        slot.links = .{};
        slot.kind = question.kind;
        slot.outcome = outcome;
        slot.absolute = question.absolute;
        slot.visited = false;
        slot.occupied = true;
        self.order.link_newest(self.slots, index);
        assert(self.order.len <= self.slots.len);
        return slot;
    }

    /// Writes `entry` into chunks of the pool, which holds space for it, and points `slot` at them.
    fn keep(self: *Cache, slot: *Slot, entry: *const cache_encode.Entry, entry_bytes: usize) void {
        var writer = cache_chunks.Writer.init(&self.pool, entry_bytes);
        cache_encode.write(&writer, entry, .write);
        slot.first = writer.finish();
        slot.entry_bytes = @intCast(entry_bytes);
        slot.aliased = entry.chain != null;
    }

    /// Writes `entry` over the chunks of the entry that `slot` holds, which are as many as it
    /// takes. Both hold the same key, folded, so the writer passes over it. The chunks, their links
    /// and the pool end as a release and a `keep` would leave them, since the pool gives back the
    /// chunks freed last first, in their order (docs/design.md §11).
    fn rewrite(self: *Cache, slot: *Slot, entry: *const cache_encode.Entry, entry_bytes: usize) void {
        assert(cache_chunks.chunks_of(slot.entry_bytes) == cache_chunks.chunks_of(entry_bytes));
        var writer = cache_chunks.Writer.over(&self.pool, slot.first, entry_bytes);
        cache_encode.write(&writer, entry, .skip);
        assert(writer.finish() == slot.first);
        slot.entry_bytes = @intCast(entry_bytes);
        slot.aliased = entry.chain != null;
    }

    fn remaining(self: *const Cache, expires_ns: u64, now_ns: u64) u32 {
        assert(expires_ns > now_ns);
        const left = (expires_ns - now_ns) / constants.ns_per_s;
        assert(left <= self.ttl_seconds_max);
        return @intCast(left);
    }

    fn acquire(self: *Cache) u16 {
        assert(self.free != none);
        const index = self.free;
        self.free = self.slots[index].links.newer;
        self.slots[index].links = .{};
        return index;
    }
};

// Tests. The hand is driven in cache_sweep.zig; these pin what a get and a put do.

const testing = std.testing;
const fixtures = @import("fixtures.zig");
const ask = fixtures.question;
const second = fixtures.second;

/// Enough slots that no test here fills the table: the hand is cache_sweep.zig's to drive.
const slot_count: usize = 4;

test "the size of a slot is pinned" {
    // Measured, not derived: Zig orders the fields (docs/design.md §18). 2984 since the slot
    // kept the chain's end, 2992 since it kept the status of DNSSEC Stage A on 2026-10-31 (§25),
    // and 5080 since it kept the chain's links on 2026-11-03 (§17 question 122). 32 since it is a
    // header, and the entry's octets are in the pool (§16 decision 69).
    try testing.expectEqual(@as(usize, 32), @sizeOf(Slot));
}

test {
    _ = limits;
    _ = cache_storage;
    _ = cache_chunks;
    _ = @import("cache_encode_test.zig");
    _ = @import("cache_space_test.zig");
    _ = @import("cache_canonical_test.zig");
    _ = @import("cache_failure.zig");
    _ = @import("cache_hit_test.zig");
    _ = @import("cache_kinds_test.zig");
    _ = @import("cache_probe_test.zig");
    _ = @import("cache_ttl_test.zig");
}

test "the entries a cache holds are counted in the smallest type that holds the most slots" {
    // TigerStyle sizes each integer (docs/design.md §20, Explicit sizes). A `u8` does not hold
    // `slots_max`, and a `u16` does.
    const Count = @typeInfo(@TypeOf(Cache.len)).@"fn".return_type.?;
    try testing.expectEqual(u16, Count);
    try testing.expect(limits.slots_max > std.math.maxInt(u8));
    try testing.expect(limits.slots_max <= std.math.maxInt(u16));
}
