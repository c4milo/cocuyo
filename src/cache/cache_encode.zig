//! The format of one entry of the cache (docs/design.md §16 decision 69, §18).
//!
//! An entry is the octets in use and no more: the key name, the answers of an answered entry, and
//! the CNAME chain when one reached them. `put` writes the format and `get` reads it back into the
//! cache's scratch, typed, so a hit hands out what it handed out when a slot held each part whole.
//! The format is the cache's own, and nothing from a peer reaches it before the codec's checks.
//! So a length that disagrees with it is a programmer error: the reader asserts, and returns no
//! error. Each integer is little-endian.
//!
//! In order:
//!
//! - The key name: its length in one octet, then its wire form, folded.
//! - The answers, on an answered entry alone: the count, the TTL the entry was given, the CNAMEs
//!   followed and whether the chain moved. Then, by the storage of the question's type
//!   (`Kind.storage`): each address as its family and the octets that family uses; or each PTR
//!   name as its length and its wire form; or the octets of record data in use, a reference for
//!   each record, and those octets.
//! - The chain, when the slot says one reached the answers: its end as a name, then the count of
//!   its links, where each owner ends, each TTL, and the owners' octets.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const wire = @import("wire");
const Name = core.Name;
const Kind = core.Kind;
const cache_chunks = @import("cache_chunks.zig");
const Writer = cache_chunks.Writer;
const Reader = cache_chunks.Reader;
const limits = @import("limits.zig");
const cache_slot = @import("cache_slot.zig");
const Scratch = cache_slot.Scratch;

/// What a put keeps of one entry.
pub const Entry = struct {
    /// The key, folded. `write` writes it as it is, so a put folds it first.
    name: *const Name,
    kind: Kind,
    /// The answers of an answered entry, or null for a negative or a failure.
    answers: ?*const wire.Answers,
    /// The life the entry is given, which the answers keep as their own TTL (`Cache.put`).
    ttl_seconds: u32,
    /// The chain that reached the answers or the negative, or null when none did.
    chain: ?Chain,

    pub const Chain = struct { end: *const Name, aliases: *const core.Aliases };
};

/// The octets that say a name's length.
const name_length_bytes: usize = @sizeOf(u8);
/// The answers' scalars: the count, the TTL, the CNAMEs followed, and whether the chain moved.
const answers_header_bytes: usize = @sizeOf(u8) + @sizeOf(u32) + @sizeOf(u8) + @sizeOf(u8);
/// The octets that say an address's family.
const family_bytes: usize = @sizeOf(u8);
/// The octets of record data in use.
const used_bytes: usize = @sizeOf(u16);
/// A reference to one record: its type, its TTL, and where its data is.
const ref_bytes: usize = @sizeOf(u16) + @sizeOf(u32) + @sizeOf(u16) + @sizeOf(u16);
/// The octets of each family's address.
const v4_bytes: usize = core.constants.address_v4_bytes;
const v6_bytes: usize = core.constants.address_v6_bytes;
/// The count of the chain's links.
const link_count_bytes: usize = @sizeOf(u8);
/// Where one link's owner ends, and the link's TTL.
const link_bytes: usize = @sizeOf(u16) + @sizeOf(u32);

/// The octets of the longest entry the format writes, which `limits.entry_bytes_max` names: a key
/// of the longest name, the answers of the largest storage, and the longest chain.
pub fn longest_bytes() usize {
    const items = @max(
        core.limits.addresses_max * (family_bytes + core.constants.address_v6_bytes),
        core.limits.ptr_names_max * name_bytes(core.limits.name_bytes_max),
        used_bytes + core.limits.records_kept_max * ref_bytes + core.limits.rdata_bytes_max,
    );
    const chain = name_bytes(core.limits.name_bytes_max) + link_count_bytes +
        core.limits.cname_hops_max * link_bytes + core.limits.chain_bytes_max;
    return name_bytes(core.limits.name_bytes_max) + answers_header_bytes + items + chain;
}

fn name_bytes(length: usize) usize {
    return name_length_bytes + length;
}

/// The octets of the key `name` at the start of an entry: its length, then its wire form.
pub fn key_bytes(name: *const Name) usize {
    return name_bytes(name.len);
}

/// The octets `write` writes for `entry`, to the octet.
pub fn bytes_of(entry: *const Entry) usize {
    var total = name_bytes(entry.name.len);
    if (entry.answers) |answers| total += answers_header_bytes + items_bytes(answers);
    if (entry.chain) |chain| {
        total += name_bytes(chain.end.len) + link_count_bytes;
        total += @as(usize, chain.aliases.count) * link_bytes + owners_bytes(chain.aliases);
    }
    assert(total <= limits.entry_bytes_max);
    return total;
}

fn items_bytes(answers: *const wire.Answers) usize {
    switch (answers.kind.storage()) {
        .addresses => {
            var total: usize = 0;
            for (answers.addresses()) |*address| total += family_bytes + address.slice().len;
            return total;
        },
        .names => {
            var total: usize = 0;
            for (answers.names()) |*name| total += name_bytes(name.len);
            return total;
        },
        .rdata => return used_bytes + @as(usize, answers.count) * ref_bytes + answers.records().used,
    }
}

fn owners_bytes(aliases: *const core.Aliases) usize {
    if (aliases.count == 0) return 0;
    return aliases.ends[aliases.count - 1];
}

/// What `write` does with the key: writes it, or passes over it in chunks that hold it already.
/// A put in place writes over its own chunks after the key (`Cache.rewrite`).
pub const Key = enum { write, skip };

/// Writes `entry` into the chunks the writer takes: `bytes_of(entry)` octets. `key` is known at
/// compile time, so each of the two puts has its own copy, with one caller, which the compiler
/// inlines. One function with a key known at run time, or two with a shared part, made calls of
/// what was inlined, and a put that adds an entry took 9 to 25 instructions more on x86-64.
pub fn write(writer: *Writer, entry: *const Entry, comptime key: Key) void {
    assert(entry.name.len >= 1);
    switch (key) {
        .write => write_name(writer, entry.name),
        .skip => writer.skip(key_bytes(entry.name)),
    }
    if (entry.answers) |answers| {
        assert(answers.kind == entry.kind);
        // A put refuses answers marked truncated (RFC 1035 §7.4), and a life over their own TTL.
        assert(!answers.truncated);
        assert(entry.ttl_seconds <= answers.ttl_seconds);
        writer.byte(answers.count);
        writer.int(u32, entry.ttl_seconds);
        writer.byte(answers.hops_used);
        writer.byte(@intFromBool(answers.aliased));
        write_items(writer, answers);
    }
    if (entry.chain) |chain| {
        write_name(writer, chain.end);
        write_aliases(writer, chain.aliases);
    }
}

fn write_name(writer: *Writer, name: *const Name) void {
    writer.byte(name.len);
    writer.write(name.wire());
}

fn write_items(writer: *Writer, answers: *const wire.Answers) void {
    switch (answers.kind.storage()) {
        .addresses => for (answers.addresses()) |*address| {
            writer.byte(@intFromEnum(address.family));
            switch (address.family) {
                .ipv4 => writer.array(v4_bytes, address.octets[0..v4_bytes]),
                .ipv6 => writer.array(v6_bytes, &address.octets),
            }
        },
        .names => for (answers.names()) |*name| write_name(writer, name),
        .rdata => {
            const records = answers.records();
            writer.int(u16, records.used);
            for (records.refs[0..answers.count]) |ref| {
                writer.int(u16, ref.kind_code);
                writer.int(u32, ref.ttl_seconds);
                writer.int(u16, ref.offset);
                writer.int(u16, ref.len);
            }
            writer.write(records.bytes[0..records.used]);
        },
    }
}

fn write_aliases(writer: *Writer, aliases: *const core.Aliases) void {
    writer.byte(aliases.count);
    for (aliases.ends[0..aliases.count]) |end| writer.int(u16, end);
    for (aliases.ttls[0..aliases.count]) |ttl| writer.int(u32, ttl);
    writer.write(aliases.bytes[0..owners_bytes(aliases)]);
}

/// Whether the entry at `first` holds `name` as its key, whatever the case of its letters.
pub fn name_equal(chunks: []const cache_chunks.Chunk, first: u32, entry_bytes: usize, name: *const Name) bool {
    var reader = Reader.init(chunks, first, entry_bytes);
    if (reader.byte() != name.len) return false;
    return reader.equal_folded(name.wire());
}

/// What a hit hands out of one entry: the scalars its slot holds, and the parts its octets hold.
pub const Held = struct {
    kind: Kind,
    answered: bool,
    aliased: bool,
};

/// Reads the entry at `first` into `scratch`: the key name, the answers, reset when the entry holds
/// none, and the chain when `held.aliased` says one reached them.
pub fn read(chunks: []const cache_chunks.Chunk, first: u32, entry_bytes: usize, held: Held, scratch: *Scratch) void {
    var reader = Reader.init(chunks, first, entry_bytes);
    read_name(&reader, &scratch.name);
    scratch.answers.reset(held.kind);
    if (held.answered) read_answers(&reader, &scratch.answers);
    if (held.aliased) {
        read_name(&reader, &scratch.canonical);
        read_aliases(&reader, &scratch.aliases);
    }
    assert(reader.left() == 0);
}

fn read_name(reader: *Reader, name: *Name) void {
    const length = reader.byte();
    assert(length >= 1 and length <= core.limits.name_bytes_max);
    name.len = length;
    reader.read(name.bytes[0..length]);
}

fn read_answers(reader: *Reader, answers: *wire.Answers) void {
    const count = reader.byte();
    answers.ttl_seconds = reader.int(u32);
    answers.hops_used = reader.byte();
    answers.aliased = reader.byte() != 0;
    switch (answers.kind.storage()) {
        .addresses => {
            assert(count <= core.limits.addresses_max);
            for (answers.items.addresses[0..count]) |*address| {
                const family: core.Family = @enumFromInt(reader.byte());
                address.* = switch (family) {
                    .ipv4 => .from_v4(reader.array(v4_bytes)),
                    .ipv6 => .from_v6(reader.array(v6_bytes)),
                };
            }
        },
        .names => {
            assert(count <= core.limits.ptr_names_max);
            for (answers.items.names[0..count]) |*name| read_name(reader, name);
        },
        .rdata => read_records(reader, &answers.items.records, count),
    }
    answers.count = count;
}

fn read_records(reader: *Reader, records: *wire.Records, count: u8) void {
    assert(count <= core.limits.records_kept_max);
    const used = reader.int(u16);
    assert(used <= core.limits.rdata_bytes_max);
    for (records.refs[0..count]) |*ref| {
        ref.* = .{
            .kind_code = reader.int(u16),
            .ttl_seconds = reader.int(u32),
            .offset = reader.int(u16),
            .len = reader.int(u16),
        };
        assert(ref.offset + ref.len <= used);
    }
    reader.read(records.bytes[0..used]);
    records.used = used;
}

fn read_aliases(reader: *Reader, aliases: *core.Aliases) void {
    const count = reader.byte();
    assert(count <= core.limits.cname_hops_max);
    for (aliases.ends[0..count]) |*end| end.* = reader.int(u16);
    for (aliases.ttls[0..count]) |*ttl| ttl.* = reader.int(u32);
    aliases.count = count;
    reader.read(aliases.bytes[0..owners_bytes(aliases)]);
}
