//! `on_response`: the checks a datagram must pass before it is believed, and what a believed
//! response does to the lookup (docs/design.md §7 and §5).
//!
//! The checks run cheapest-and-most-decisive first: the length, then the transaction id, then the
//! source endpoint, then the header's shape, then the question section byte for byte with its
//! case. The answer section is walked only after all of them pass. The security order and the fast
//! order are the same order. A question echoed in lowercase can mark its server as one that
//! lowercases the name, and the response is ignored all the same (§7). Check 5's compare and that
//! mark are `lookup_response_case.zig`'s.
//!
//! Anything that fails a check is `ignored`, in any state, and the wait stands. A late datagram
//! for a settled lookup is normal for a caller with one socket, so it is an operational event and
//! not a programmer error. A datagram that passes every check and then turns out to hold a
//! malformed answer section is also ignored: the deadline moves the lookup on, which is what an
//! off-path attacker must not be able to do for it (§16 decision 10).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const wire = @import("wire");
const Endpoint = core.Endpoint;
const lookup_module = @import("lookup.zig");
const Lookup = lookup_module.Lookup;
const Verdict = lookup_module.Verdict;
const Cause = lookup_module.Cause;
const security = @import("lookup_security.zig");
const policy = @import("lookup_policy.zig");
const cookies = @import("lookup_cookie.zig");
const bound = @import("lookup_bound.zig");
const cookie_response = @import("lookup_response_cookie.zig");
const casing = @import("lookup_response_case.zig");
const failure_module = @import("lookup_failure.zig");
const validate_module = @import("lookup_validate.zig");
const earlier_module = @import("lookup_earlier.zig");

pub fn on_response(self: *Lookup, message: []const u8, from: Endpoint, now_ns: u64) Verdict {
    self.see(now_ns);
    // A response the current try's checks refuse may be an earlier try's (docs/design.md §5,
    // Tries kept open). Most lookups keep no try open, and their datagrams pay one test.
    const accepted = accepted_header(self, message, from) orelse
        return if (self.tries.count == 0) .ignored else earlier_module.on_response(self, message, from, now_ns);
    assert(!self.is_settled());
    return apply(self, message, accepted, now_ns);
}

/// What the checks of §7 let through: the header, and what the OPT record said when there was
/// one.
pub const Accepted = struct {
    /// The header's flags, which are all the lookup reads of the header once the checks passed. A
    /// whole header here would hold its counts in registers or on the stack across the body that
    /// reads the message, for a callee that takes it whole (docs/performance.md).
    flags: u16,
    /// The COOKIE option the OPT carried; null for no OPT, or an OPT with no cookie.
    cookie: ?wire.CookieView,
    /// The rcode's eight high bits, from the OPT record's TTL (RFC 6891 §6.1.3).
    extended_rcode_high: u8,
    /// How long an HTTP cache held a DoH answer, which every TTL loses (RFC 8484 §5.1); zero
    /// over every other transport.
    age_seconds: u32 = 0,

    /// TC (RFC 1035 §4.1.1), as `wire.Header.truncated` reads it.
    pub fn truncated(self: *const Accepted) bool {
        return self.flags & wire.constants.flag_truncated != 0;
    }

    /// AD (RFC 4035 §3.2.3), as `wire.Header.authentic_data` reads it.
    pub fn authentic_data(self: *const Accepted) bool {
        return self.flags & wire.constants.flag_authentic_data != 0;
    }

    /// The header's four bits of the response code, as `wire.Header.rcode_bits` reads them.
    pub fn rcode_bits(self: *const Accepted) u8 {
        return @intCast(self.flags & wire.constants.rcode_mask);
    }
};

/// Every check of §7, in order. Returns what was read when the message is ours, and null when it
/// is not. A message that is not ours touches nothing but the case mark. Its server can learn
/// that it lowercases the name, and the lookup can learn that the reply marked its try
/// (`lookup_response_case.zig`).
pub inline fn accepted_header(self: *Lookup, message: []const u8, from: Endpoint) ?Accepted {
    if (self.state != .awaiting_udp and self.state != .awaiting_tcp) return null;
    // Over DoH or DoQ an answer comes by its transaction, and never as a datagram
    // (docs/design.md §22, §23).
    if (self.config.sends_requests()) return null;
    const header = header_of(message) orelse return null;
    // 2. The transaction id: sixteen bits, and the most selective check there is.
    if (header.id != self.transaction.id) return null;
    // 3. The source: this server, on this port. An answer from the right host on the wrong port is
    //    not an answer to our query (RFC 5452 §4.4, §4.5).
    const server = if (self.state == .awaiting_tcp) self.server_tcp() else self.server();
    if (!server.equal(&from)) return null;
    return accepted_shape(self, message, header);
}

/// 1. A message too short to hold a header, or longer than a message can be.
pub fn header_of(message: []const u8) ?wire.Header {
    if (message.len > core.limits.message_bytes_max) return null;
    return wire.header.parse(message) catch null;
}

/// Checks 4 to 6 of §7, which an answer over DoH or DoQ passes as well (docs/design.md §22, §23).
/// A reply that fails check 5 can mark its server and its try (`lookup_response_case.zig`).
pub fn accepted_shape(self: *Lookup, message: []const u8, header: wire.Header) ?Accepted {
    // 4. A response to a standard query, not a query and not another opcode.
    if (!header.is_response()) return null;
    if (header.opcode() != wire.constants.opcode_query) return null;
    // 5. One question, byte-identical to the one asked (RFC 5452 §9.1), case included: DNS-0x20
    //    lives here, the practice of the expired draft-vixie-dnsext-dns0x20. More than one is
    //    malformed (RFC 9619 §4), and none echoes nothing to compare.
    if (header.qdcount != 1) return null;
    if (!casing.echoes_question(self, message)) {
        casing.case_change(self, message);
        return null;
    }
    // 6. The cookie (RFC 7873 §5.3): the client cookie must be the one this lookup's query
    //    carried, and a server that has given a server cookie must give one again.
    const opt = opt_of(message, &self.current) orelse return null;
    if (!cookies.accepted(self, opt.cookie)) return null;
    return .{ .flags = header.flags, .cookie = opt.cookie, .extended_rcode_high = opt.extended_rcode_high };
}

pub const OptFields = struct { cookie: ?wire.CookieView, extended_rcode_high: u8 };

/// The OPT record's fields; the defaults when the message carries no OPT; null when it is
/// malformed: a version cocuyo does not speak (RFC 6891 §6.1.3), an owner that is not the root
/// (§6.1.2), or a COOKIE option of a length neither form allows (RFC 7873 §5.2.2). `question` is
/// the name the message echoes, read for its length alone: where the sections start.
pub fn opt_of(message: []const u8, question: *const core.Name) ?OptFields {
    const record = (wire.response_opt.find(message, question) catch return null) orelse
        return .{ .cookie = null, .extended_rcode_high = 0 };
    const opt = wire.edns.parse(record.class, record.ttl_seconds) catch return null;
    const cookie = wire.edns.find_cookie(record.rdata) catch return null;
    return .{ .cookie = cookie, .extended_rcode_high = opt.extended_rcode_high };
}

/// What a response the checks of §7 let through does to the lookup. Past check 5 the name is read
/// for its length alone, which says where the question ends: the sections are walked from there,
/// and the answer's names are compared with `current` without regard to case. The case the query
/// carried is check 5's alone (`lookup_response_case.zig`).
pub fn apply(self: *Lookup, message: []const u8, accepted: Accepted, now_ns: u64) Verdict {
    // Check 5 found the question, `current`'s length of it, inside the message.
    assert(message.len >= wire.response.section_start(&self.current));
    // The checks of §7 passed, the cookie's among them, so the server cookie is cached whatever
    // the lookup makes of the rest: an error, or a response it ignores (RFC 7873 §5.3).
    cookies.learn(self, accepted.cookie);
    // Truncation over UDP sends this server's answer to TCP. Over a stream it sends the lookup
    // nowhere: a stream's limit is 65535 octets (RFC 9250 §4.6), and there is no larger channel
    // to ask over. No RFC says what a client does with TC there: cocuyo reads the message
    // (docs/design.md §5), as `ignore_truncation` has it read one over UDP, and `collect` marks
    // the answer it gives.
    if (accepted.truncated() and !over_stream(self) and !self.config.ignore_truncation) {
        record_response(self, accepted.cookie, null, now_ns);
        // An earlier try's TC=1 closes that try alone: its server answered, and the lookup waits
        // on its current try (docs/design.md §5, Tries kept open).
        if (!self.hearing_earlier) bound.to_stream(self, now_ns);
        return .accepted;
    }
    const bits = (@as(u16, accepted.extended_rcode_high) << wire.constants.extended_rcode_low_bits) |
        accepted.rcode_bits();
    const rcode = wire.Rcode.from_bits(bits) orelse return .ignored;
    const read_action = policy.rcode_action(rcode, self.flags.edns_enabled, self.config.check_response);
    // Under validation EDNS0 is never turned off: a query without OPT has no DO, and its answer
    // no signatures, so FORMERR fails the server (docs/design.md §25, Stage B rule 4).
    const action = if (read_action == .retry_without_edns and validate_module.validating(self))
        policy.RcodeAction.next_server
    else
        read_action;
    // Only a response that is not NOERROR is read for why (§16 decision 64).
    if (rcode != .no_error) failure_module.note_extended_error(self, message);
    // NOERROR is believed only once its answer section is read, so `collect` tells the server's
    // state what it received.
    if (action == .collect) return collect(self, message, accepted, now_ns);
    if (action == .next_candidate) return name_error(self, message, accepted, rcode, now_ns);
    return failed_rcode(self, accepted, action, rcode, now_ns);
}

/// An rcode that is neither NOERROR nor NXDOMAIN: the server failed, a retry, or the end.
fn failed_rcode(self: *Lookup, accepted: Accepted, action: policy.RcodeAction, rcode: wire.Rcode, now_ns: u64) Verdict {
    // An earlier try's reply that would move the lookup on closes that try alone, and its rcode
    // is its server's failure (docs/design.md §5, Tries kept open; the model's `passed`).
    if (self.hearing_earlier and moves_on(action)) {
        record_response(self, accepted.cookie, .{ .rcode = rcode }, now_ns);
        return .accepted;
    }
    record_response(self, accepted.cookie, cause_of(self, action, rcode), now_ns);
    switch (action) {
        .collect, .next_candidate => unreachable,
        .next_server => self.next_server(now_ns),
        .retry_without_edns => if (bound.spent(self, bound.fresh(self))) {
            // The server has had its queries for the name: no retry (RFC 9520 §3.1).
            self.next_server(now_ns);
        } else {
            // The same server, asked again without the OPT record (RFC 6891 §6.2.2).
            self.flags.edns_enabled = false;
            self.restart(now_ns);
        },
        .retry_with_cookie => cookie_response.on_bad_cookie(self, now_ns),
        // The caller asked for the server's answer whatever it is (§19 step 11). YXDOMAIN is the
        // same answer from each server (§16 decision 57).
        .fail, .name_too_long => self.fail(policy.error_of(rcode)),
    }
    return .accepted;
}

/// NXDOMAIN, which a validating lookup acts on as its proof says (RFC 9824 §8).
fn name_error(self: *Lookup, message: []const u8, accepted: Accepted, rcode: wire.Rcode, now_ns: u64) Verdict {
    // A lookup with no validator pays nothing for one (docs/performance.md).
    if (self.conjunctions.checked == .not_validating) return negative(self, message, accepted, true, std.math.maxInt(u32), now_ns);
    switch (validate_module.weigh(self, message, rcode, recorder_of(&accepted.cookie), now_ns)) {
        .moved => return .accepted,
        .negative => |proved| return negative(self, message, accepted, proved.name_error, proved.ttl_seconds, now_ns),
        .act => return negative(self, message, accepted, true, std.math.maxInt(u32), now_ns),
    }
}

/// A negative the lookup acts on: a name error or no data, the next search candidate, and a TTL
/// no longer than `ttl_seconds`, which a secure proof bounds (docs/design.md §25 item 7). The SOA
/// in the authority section says how long a cache may remember it (RFC 2308 §5); a message with no
/// SOA, or a malformed one, says nothing, and nothing is zero, which is not cached. The walk keeps
/// the smallest of every candidate's.
fn negative(self: *Lookup, message: []const u8, accepted: Accepted, is_name_error: bool, ttl_seconds: u32, now_ns: u64) Verdict {
    record_response(self, accepted.cookie, null, now_ns);
    security.acted_on(self, accepted.authentic_data());
    if (!is_name_error) self.flags.had_no_data = true;
    bound_walk(self, @min(ttl_seconds, negative_ttl(self, message, &self.current, accepted.age_seconds)));
    // After the TTL, which reads the sections from the name the message echoes.
    follow_to_negative(self, message);
    self.next_candidate(now_ns);
    return .accepted;
}

/// A negative's message may hold the CNAMEs that led to the name with no data, or to the name
/// that does not exist (RFC 1034 §3.6.2, RFC 2308 §2.1). The chain moves through them, so the
/// failure reports its links and its end (docs/design.md §5, The chain a lookup keeps). A chain
/// the message cannot carry leaves the lookup as it was: the negative still stands.
fn follow_to_negative(self: *Lookup, message: []const u8) void {
    const before = self.current;
    const links_before = self.aliases.count;
    _ = wire.response.collect(message, &self.current, self.question.kind, self.cname_hops, &self.aliases, &self.answers) catch {
        self.current = before;
        self.aliases.truncate(links_before);
        return;
    };
    if (!self.answers.aliased) return;
    if (self.flags.mix_case) {
        self.current.fold_case();
        self.aliases.fold_case(links_before);
    }
    self.flags.aliased = true;
    self.cname_hops = self.answers.hops_used;
    assert(self.aliases.count == self.cname_hops);
}

/// `record_response`, for the validator's verdict to call with the response's cookie.
fn recorder_of(cookie: *const ?wire.CookieView) validate_module.ResponseRecorder {
    return .{ .context = cookie, .call = record_called };
}

fn record_called(context: *const anyopaque, lookup: *Lookup, cause: ?Cause.Kind, now_ns: u64) void {
    const cookie: *const ?wire.CookieView = @ptrCast(@alignCast(context));
    record_response(lookup, cookie.*, cause, now_ns);
}

/// What an answer the lookup takes says of the server that sent it (docs/design.md §19 step 12).
/// It is one sample of the server's latency (§5). An answer with a cause says that the server
/// failed the lookup. It counts against the server, as a timeout does. Its cause replaces the
/// one that the lookup held (§5, The cause of a failure). Any other is the server up. Its lack
/// of a COOKIE option can start the server's silence (RFC 9018 §3, `lookup_cookie.zig`). Called
/// before the lookup moves on, while the current server and transaction are still the ones
/// answered. A response the lookup ignores is taken as never received (§16 decision 10) and
/// never comes here. Its server cookie was cached all the same, by `apply`.
fn record_response(self: *Lookup, cookie: ?wire.CookieView, cause: ?Cause.Kind, now_ns: u64) void {
    assert(self.state == .awaiting_udp or self.state == .awaiting_tcp);
    const slot = self.server_slot();
    self.servers.record_latency(slot, now_ns - self.sent_at_ns, now_ns);
    if (cause) |failed| {
        self.servers.record_failure(slot, now_ns);
        failure_module.keep(self, failed);
    } else {
        self.servers.record_success(slot);
    }
    cookies.note_missing_cookie(self, cookie, now_ns);
    assert((cause != null) == (self.servers.failures(slot) > 0));
}

/// Whether an rcode's action moves the lookup to another server or asks this one again: what a
/// reply to an earlier try does not do (docs/design.md §5, Tries kept open).
fn moves_on(action: policy.RcodeAction) bool {
    assert(action != .collect and action != .next_candidate);
    return switch (action) {
        .next_server, .retry_without_edns, .retry_with_cookie => true,
        .collect, .next_candidate, .fail, .name_too_long => false,
    };
}

/// The cause a response keeps, its rcode, when that rcode fails the server; null when it does not.
fn cause_of(self: *const Lookup, action: policy.RcodeAction, rcode: wire.Rcode) ?Cause.Kind {
    if (!fails_server(self, action)) return null;
    // NOERROR is collected and NXDOMAIN moves to the next candidate: neither fails a server.
    assert(rcode != .no_error and rcode != .name_error);
    return .{ .rcode = rcode };
}

/// Whether an rcode's action is the server failing the lookup: SERVFAIL, REFUSED, NOTIMP and
/// BADVERS while `check_response` is on, FORMERR without EDNS0, and a BADCOOKIE that fails the
/// lookup over. One with a retry left is not: it has the fresh server cookie, or TCP, to try
/// (RFC 7873 §5.3).
fn fails_server(self: *const Lookup, action: policy.RcodeAction) bool {
    assert(action != .collect);
    return switch (action) {
        .next_server => true,
        .retry_with_cookie => cookie_response.bad_cookie_fails(self),
        // A FORMERR whose retry the bound forbids is the server failing, as one without EDNS0 is
        // (RFC 9520 §3.1).
        .retry_without_edns => bound.spent(self, bound.fresh(self)),
        // YXDOMAIN is the same answer from each server, so it fails no server (§16 decision 57).
        .collect, .next_candidate, .fail, .name_too_long => false,
    };
}

/// Whether the answer is read as one over a stream: it came over TCP, or over DoH or DoQ, where
/// there is nowhere else to ask (docs/design.md §22, §23).
pub fn over_stream(self: *const Lookup) bool {
    return self.state == .awaiting_tcp or self.config.sends_requests();
}

/// Whether the message read may hold a partial set of records. TC says it was cut to fit its
/// channel, whichever channel that was, and over DoH it can say the server could not get the full
/// answer. The lookup reads such a message over a stream, and over UDP under `ignore_truncation`.
fn possibly_partial(self: *const Lookup, accepted: *const Accepted) bool {
    // TC: "this message was truncated due to length greater than that permitted on the
    // transmission channel" (RFC 1035 §4.1.1), or the server's best answer (RFC 8484 §10).
    const cut = accepted.truncated();
    // Over UDP without the knob, a truncated answer sent the lookup to TCP before it was read.
    assert(!cut or over_stream(self) or self.config.ignore_truncation);
    return cut;
}

/// The negative TTL a message carries, or zero, less its `Age` over DoH (RFC 8484 §5.1) and
/// bounded by the chain. A malformed authority section is not a reason to refuse a message whose
/// rcode was already acted on; it is a reason not to cache it. `question` is the name the message
/// echoes, read for its length alone.
fn negative_ttl(self: *const Lookup, message: []const u8, question: *const core.Name, age_seconds: u32) u32 {
    const carried = wire.response.negative_ttl_seconds(message, question) catch 0;
    return bounded_by_chain(self, carried -| age_seconds);
}

/// A TTL no longer than the CNAMEs earlier messages moved the chain through. The end is cached
/// under the name asked, which reaches it through them, and each may be kept no longer than its
/// own TTL (RFC 1035 §3.2.1). Read before `cname_hops` takes this message's hops.
fn bounded_by_chain(self: *const Lookup, ttl_seconds: u32) u32 {
    if (self.cname_hops == 0) return ttl_seconds;
    return @min(ttl_seconds, self.chain_ttl_seconds);
}

/// Keeps a candidate's negative TTL when it is the walk's smallest. RFC 1034 §3.1 completes a
/// relative name against a search list and leaves how to read the list to each implementation;
/// this walk is `resolv.conf`'s. Its end is kept under the name as asked, past this candidate:
/// once the negative runs out, a new walk may stop here (docs/design.md §5).
fn bound_walk(self: *Lookup, ttl_seconds: u32) void {
    // The walk moves on only while the lookup runs. A settled lookup has reported its end, and a
    // memory may hold it already.
    assert(!self.is_settled());
    // A negative "MUST NOT be used again" once its TTL reaches zero (RFC 2308 §5).
    self.negative_ttl_seconds = @min(self.negative_ttl_seconds, ttl_seconds);
    assert(self.negative_ttl_seconds <= ttl_seconds);
}

/// A TTL no larger than the negative TTL of any candidate the walk moved past to reach it.
fn bounded_by_walk(self: *const Lookup, ttl_seconds: u32) u32 {
    // The answer is kept past those negatives, each kept no longer than its TTL (RFC 2308 §5).
    const bounded = @min(ttl_seconds, self.negative_ttl_seconds);
    assert(bounded <= self.negative_ttl_seconds and bounded <= ttl_seconds);
    return bounded;
}

fn collect(self: *Lookup, message: []const u8, accepted: Accepted, now_ns: u64) Verdict {
    // A lookup with no validator pays nothing for one: the body is inlined with nothing to agree
    // with, which the compiler folds away (docs/performance.md).
    if (self.conjunctions.checked != .not_validating) return collect_checked(self, message, accepted, now_ns);
    return collect_as(self, message, accepted, .{}, now_ns);
}

/// A validating lookup's NOERROR: the validator's verdict first.
fn collect_checked(self: *Lookup, message: []const u8, accepted: Accepted, now_ns: u64) Verdict {
    @branchHint(.cold);
    const expected = switch (validate_module.weigh(self, message, .no_error, recorder_of(&accepted.cookie), now_ns)) {
        .moved => return .accepted,
        // A proof of a negative under NOERROR, compact denial's name error among them (RFC 9824
        // §3.1), is acted on as the proof says.
        .negative => |proved| return negative(self, message, accepted, proved.name_error, proved.ttl_seconds, now_ns),
        .act => |act| act,
    };
    return collect_as(self, message, accepted, expected, now_ns);
}

/// Collects a NOERROR message whose records must be what `expected` says, when it says.
inline fn collect_as(self: *Lookup, message: []const u8, accepted: Accepted, expected: validate_module.Act, now_ns: u64) Verdict {
    // The chain walk moves `current`, so it is restored when the walk fails: a lookup must not be
    // left pointing at half a chain by a message it then ignores.
    const before = self.current;
    const links_before = self.aliases.count;
    const outcome = wire.response.collect(
        message,
        &self.current,
        self.question.kind,
        self.cname_hops,
        &self.aliases,
        &self.answers,
    ) catch |err| {
        self.current = before;
        self.aliases.truncate(links_before);
        // A chain past `cname_hops_max`, a loop above all, is the server's answer and not a
        // malformed one: it passed every check of §7. Alias loops are an error passed back to
        // the client (RFC 1034 §3.6.2, §5.2.2), and §5 names it.
        if (err == error.ChainTooLong) {
            security.acted_on(self, accepted.authentic_data());
            record_response(self, accepted.cookie, null, now_ns);
            self.fail(core.Error.ChainTooLong);
            return .accepted;
        }
        return .ignored;
    };
    // A secure message's records must be what its proof says they are: an answer, or a chain
    // whose end the message does not say. Records of another shape are bogus.
    if (expected.ending) |ending| if (!agrees(outcome, ending)) {
        self.current = before;
        self.aliases.truncate(links_before);
        validate_module.rejected(self, recorder_of(&accepted.cookie), now_ns);
        return .accepted;
    };
    security.acted_on(self, accepted.authentic_data());
    record_response(self, accepted.cookie, null, now_ns);
    // A name the chain moved to came off the wire, and a server that compressed it to a pointer
    // into the question it echoed handed back cocuyo's own case randomisation. That case is noise
    // cocuyo made, not the server's spelling, so it is folded away before anyone reads it.
    if (self.flags.mix_case and self.answers.aliased) {
        self.current.fold_case();
        self.aliases.fold_case(links_before);
    }
    // "DoH clients MUST account for the Age response header field's value" (RFC 8484 §5.1): this
    // message's TTLs lose it before the chain's earlier ones, which lost their own, bound them.
    self.answers.age(self.question.kind, accepted.age_seconds);
    // "When a response is truncated, and a resolver doesn't know whether it has a complete set,
    // it should not cache a possibly partial set of RRs" (RFC 1035 §7.4): the answer says so.
    if (possibly_partial(self, &accepted)) self.answers.truncated = true;
    switch (outcome) {
        .answered => {
            assert(self.answers.count > 0);
            self.answers.ttl_seconds = bounded_by_chain(self, self.answers.ttl_seconds);
            self.answers.ttl_seconds = bounded_by_walk(self, self.answers.ttl_seconds);
            // A secure answer is kept no longer than its signatures allow (docs/design.md §25 item 7).
            self.answers.ttl_seconds = @min(self.answers.ttl_seconds, expected.ttl_seconds);
            self.flags.aliased = self.answers.aliased or self.flags.aliased;
            self.cname_hops = self.answers.hops_used;
            self.state = .done;
        },
        .chain_incomplete => {
            assert(self.answers.aliased);
            self.chain_ttl_seconds = @min(bounded_by_chain(self, self.answers.ttl_seconds), expected.ttl_seconds);
            self.flags.aliased = true;
            // Another name, whose waits for keys start again (docs/design.md §25, step 11).
            self.conjunctions.key_asks = 0;
            self.cname_hops = self.answers.hops_used;
            // The server just answered, so it is the healthy one: ask it about where the chain
            // went, with a new transaction. The target is another name, so another query, and no
            // retry of the last (RFC 9520 §3.1). An answer to a try of the last name would answer
            // another question (docs/design.md §5, Tries kept open).
            self.sends = .{};
            self.tries.clear();
            self.restart(now_ns);
        },
        .no_data => {
            self.current = before;
            self.flags.had_no_data = true;
            // NODATA takes the SOA minimum too (RFC 2308 §2.2), which is where this differs from
            // c-ares (docs/design.md §18). TC set does not change it: truncation "should start at
            // the end of the response" (RFC 1035 §6.2), so a message that still holds the SOA of
            // its authority section holds the whole of its answer section, empty.
            bound_walk(self, negative_ttl(self, message, &before, accepted.age_seconds));
            self.next_candidate(now_ns);
        },
    }
    return .accepted;
}

/// Whether a collection is what a secure message's proof says it is.
fn agrees(outcome: wire.Outcome, ending: core.validation.Ending) bool {
    return switch (outcome) {
        .answered => ending == .answer,
        .chain_incomplete => ending == .alias,
        .no_data => false,
    };
}
