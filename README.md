# cocuyo

[![CI](https://github.com/c4milo/cocuyo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/c4milo/cocuyo/actions/workflows/ci.yml)
[![Coverage](https://raw.githubusercontent.com/c4milo/cocuyo/badges/.github/badges/coverage.svg)](https://github.com/c4milo/cocuyo/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/c4milo/cocuyo)](https://github.com/c4milo/cocuyo/releases/latest)
[![License](https://img.shields.io/github/license/c4milo/cocuyo)](LICENSE)

A DNS resolver library for Zig that owns the DNS protocol and none of the I/O.

cocuyo builds queries, reads responses and decides what to do next. It never opens a socket,
starts a thread, sets a timer or allocates memory. Each function that would block returns a value
that names the I/O it needs, and your program does that I/O: a blocking socket, epoll, kqueue,
io_uring, or a completion loop you already run.

cocuyo is written from the RFCs, as a replacement for c-ares. The name is the Colombian word for
the firefly, and for a car's hazard lights.

> **Status: 0.10.0.** The library is complete against its plan. It needs Zig 0.16.0. Until 1.0, a
> minor version can change the API.

## Why cocuyo

c-ares does two jobs: the DNS protocol, and the sockets it speaks it over. To embed it, you join
its event loop to yours through `ARES_OPT_SOCK_STATE_CB` and `ares_process`. To test it, you need
a network. cocuyo does the first job only, and that gives you four things:

- **It fits your loop.** You send the bytes it gives you, and you give it the bytes you receive.
  The same library runs under a blocking socket and under io_uring.
- **Its memory is yours, sized once.** You give cocuyo its lookup table and its cache at init. It
  never allocates, so it has no allocator and no out-of-memory path.
- **It is deterministic.** Time and randomness are arguments. The same seed and the same clock
  replay a lookup byte for byte, so its tests need no network.
- **It checks itself in production.** Assertions stay on in each build. A malformed response is an
  error value. A broken internal rule stops the program.

## When to choose it, and when not to

cocuyo sends queries to the servers you give it. It is not your operating system's resolver, and
it does not see what that resolver sees:

- **macOS** resolves through the configuration of each interface and through mDNSResponder, for
  `.local` names and for split DNS on a VPN. `/etc/resolv.conf` shows none of that.
- **Linux with systemd-resolved** usually lists the 127.0.0.53 stub in `/etc/resolv.conf`, so
  cocuyo sees close to what other programs see. A static list there hides the domains of each link.
- **On each system**, `HostResolver` reads the hosts file. Another lookup uses that file only when you
  give it the parsed entries, which `cocuyo_system` can read for you. cocuyo never asks nsswitch, NIS, LDAP or
  mDNS.

Choose cocuyo for a resolver that is explicit, testable and the same on each host: a server, a
proxy, a container or an embedded system. Choose `getaddrinfo` on a thread when you need exactly
what the rest of the machine sees.

## What it does

| Area | What cocuyo provides |
| --- | --- |
| Lookups | One question for each lookup, of any record type. A, AAAA, PTR, CNAME, NS, SOA, MX, TXT, SRV, NAPTR, TLSA, SVCB, HTTPS, URI, CAA and more are read into fields. Each other type is handed out whole, through `Kind.of(code)` |
| Many lookups | `Resolver`, a bounded table of lookups that finds the lookup each datagram belongs to |
| `getaddrinfo` shape | `AddressLookup` joins A and AAAA, the hosts file and the search list, and orders addresses by RFC 6724. `NameLookup` does the reverse. With rotor, [`HostResolver`](docs/usage.md#the-addresses-of-a-host) resolves a host name to its addresses |
| Transport | UDP with EDNS0 (RFC 6891) and its fallback, and TCP on truncation or by choice (RFC 7766) |
| Encryption | DNS over TLS (RFC 7858, strict as RFC 8310 asks), over QUIC (RFC 9250) and over HTTPS (RFC 8484) on HTTP/3, HTTP/2 or HTTP/1.1, in the engine |
| Robustness | Retries with each server's wait set from its measured latency, rotation, and failover that counts failures for each server |
| Configuration | `resolv.conf`, `RES_OPTIONS`, `LOCALDOMAIN` and the hosts file. The module `cocuyo_system` reads them, or the library parses the bytes of the files you read |
| Cache | Optional, in memory you give it, with a TTL cap, SIEVE eviction, negative answers (RFC 2308) and resolution failures (RFC 9520) |
| Security | DNS cookies (RFC 7873), DNS-0x20 case randomisation, a source-port hint, and strict response matching |
| DNSSEC | Off by default. Stage A relies on the AD bit of the server, and Stage B validates each answer from trust anchors you give it |

The search-list walk matches glibc 2.39, musl 1.2.5 and c-ares 1.34.8 on the wire, with one
difference. On SERVFAIL, cocuyo stops and reports the failure, as c-ares does. glibc moves on to
the next search domain and hides the failure.

## How it works

You own the loop. cocuyo tells you what to do next, and you tell it what happened. This is the loop
of [`examples/udp_blocking.zig`](examples/udp_blocking.zig), shortened. `socket` is your UDP
socket, and `clock` is a monotonic clock in nanoseconds:

<!-- readme-check: loop -->
```zig
var servers = cocuyo.Servers.init(&config, seed);
var lookup: cocuyo.Lookup = undefined;
lookup.init(&config, &servers, &try cocuyo.Question.parse(name, .a), seed);
var query: [cocuyo.limits.query_bytes_max]u8 = undefined;

while (true) {
    switch (lookup.poll(clock.read(), &query)) {
        .send_udp => |send| {
            // From a port bound at send.local_port_hint, where the socket allows it.
            try socket.send(send.server, send.message_bytes);
            lookup.on_sent(clock.read());
        },
        .wait_until_ns => |deadline_ns| {
            // Receive until the deadline, and hand over whatever arrived.
            if (try socket.receive_until(deadline_ns)) |datagram| {
                _ = lookup.on_response(datagram.bytes, datagram.from, clock.read());
            }
        },
        .connect_tcp, .send_tcp => {
            // The answer was truncated: the same exchange over TCP.
        },
        .send_request => {
            // A DoH or DoQ server: an HTTP or a QUIC client carries the bytes, as the engine does.
        },
        .done => |answer| return answer, // addresses, TTL, canonical name
        .failed => |failure| return failure.err,
        .walked => unreachable, // a walk for keys is a validating table's, never a bare lookup's
    }
}
```
- `failure.err` says how a lookup ended, and `failure.cause` says why a server failed it.
- `Resolver` runs many lookups with one `poll`, one deadline and one `on_datagram` call for each
  datagram.
- The engine in [`io/`](io), the module `cocuyo_rotor`, runs a whole `Resolver` over
  [rotor](https://github.com/c4milo/rotor), a completion loop by the same author. rotor runs on
  io_uring or epoll on Linux, and on kqueue on macOS. rotor is optional: a project that depends on
  cocuyo fetches nothing else.

[docs/usage.md](docs/usage.md) has each failure cause, the calls that take each one, and the engine
on your own loop.

## Quick start

Add cocuyo to your package, pinned to a release:

```bash
zig fetch --save "git+https://github.com/c4milo/cocuyo?ref=v0.10.0"
```

Import its modules in `build.zig`. The library is the module `cocuyo`. The engine is a second
module, `cocuyo_rotor`, whose `rotor` import your build binds to your rotor. Ask rotor for its
release build, as you ask cocuyo: a rotor asked for no mode builds Debug.

<!-- readme-check: build -->
```zig
const cocuyo = b.dependency("cocuyo", .{ .target = target, .release = true });
exe.root_module.addImport("cocuyo", cocuyo.module("cocuyo"));

// Only to read the DNS settings of the system.
exe.root_module.addImport("cocuyo_system", cocuyo.module("cocuyo_system"));

// Only for the engine, over a rotor your build already depends on.
const engine = cocuyo.module("cocuyo_rotor");
const rotor = b.dependency("rotor", .{ .target = target, .release = true });
engine.addImport("rotor", rotor.module("rotor"));
exe.root_module.addImport("cocuyo_rotor", engine);
```

To get only the addresses of a host name, use
[`HostResolver`](docs/usage.md#the-addresses-of-a-host). The rest of this section is for a program
that drives the lookups itself.

Then give the library its memory and ask it for its first action. `config` is a `Config`. Take it
from the `config` field of what [`cocuyo_system.read`](docs/usage.md#the-settings-of-the-system)
returns or from `cocuyo.resolv_conf.parse`, or build it by hand. `seed` comes from a secure random
source, and `now_ns` is a monotonic clock in nanoseconds:

<!-- readme-check: quick-start -->
```zig
const cocuyo = @import("cocuyo");

var slots: [64]cocuyo.Slot = @splat(.{});
var keys: [cocuyo.Resolver.keys_for(64)]cocuyo.MatchKey = @splat(.{}); // 4,096: 64 for each slot
var cache_memory: [cocuyo.Cache.bytes_for(1024)]u8 = undefined; // 309 KiB: 1,024 answers

const cap_seconds = config.cache_ttl_seconds_max; // no answer is kept longer: an hour by default
var cache = cocuyo.Cache.init(&cache_memory, seed, cap_seconds);
var table = cocuyo.Resolver.init(&slots, &keys, &config, seed);
table.use_memory(cocuyo.remembered_by(&cache)); // optional: the cache under every lookup

_ = try table.start(&try cocuyo.Question.parse("example.com.", .a));
var query: [cocuyo.limits.query_bytes_max]u8 = undefined;
const event = table.poll(now_ns, &query).?; // event.action is .send_udp: the bytes, and where
```
The engine takes the cache's memory the same way, at `init` and again at `reinit`, and builds the
cache itself. Give it `null` and it has no cache. `loop` is your `rotor.Loop`, and `allocator` and
`answers` stand for where your memory and your configuration come from:

<!-- readme-check: engine -->
```zig
const cocuyo = @import("cocuyo");
const dns = @import("cocuyo_rotor");

const Resolver = dns.Resolver(.{
    .lookups = dns.constants.lookups_default,
    .tag = dns.constants.tag_default,
    .reactor = .hosted,
    .group_buffers = dns.constants.group_buffers_default,
    .tcp_connections = dns.constants.tcp_connections_default,
    .tcp_group_buffers = dns.constants.tcp_group_buffers_default,
    .requests = null,
    .tcp_message_bytes = dns.limits.tcp_message_bytes_max,
    .tls = dns.tls.None,
    .quic = dns.quic.None,
    .doh = dns.channel.None,
});
var resolver: Resolver = undefined;
// A size known when you compile: 1,024 answers, the size measured below, 309 KiB.
var cache_memory: [cocuyo.Cache.bytes_for(dns.constants.cache_entries_default)]u8 = undefined;
try resolver.init(&loop, &config, &cache_memory, seed, now_ns);

// A size read at run time, handed over at a `reinit`. The engine must be idle.
if (!cocuyo.Cache.entries_valid(answers)) return error.CacheSizeOutOfRange;
const larger = try allocator.alloc(u8, cocuyo.Cache.bytes_for(answers));
try resolver.reinit(&config, larger, new_seed, now_ns);
```
[docs/usage.md](docs/usage.md#memory-and-configuration) has the rules for this memory: its size,
how long it must stay valid, and what a failed `reinit` keeps. [`examples/`](examples) holds
complete programs that resolve real names against real servers, and
[build and test](#build-and-test) has the command for each.

> **The seed must come from a cryptographically secure random source, never from the clock.**
> cocuyo draws the transaction id, the source-port hint, the DNS-0x20 case pattern and the DNS
> client cookie from it. A guessable seed makes a guessable query, and an attacker can spoof a
> guessable query.

## Encrypted transports

The engine carries DNS over TLS, over QUIC and over HTTPS on HTTP/3, HTTP/2 or HTTP/1.1. The TLS is
[chapulin](https://github.com/c4milo/chapulin)'s TLS 1.3, through
[colibri](https://github.com/c4milo/colibri). A lookup's policy, failover and cache are the same as
over UDP.

- Each server is authenticated strictly (RFC 8310), by the name on its certificate, by SPKI pins of
  its key, or by both. cocuyo does not ask a server that it cannot authenticate.
- Each hello offers the post-quantum hybrid X25519MLKEM768 beside x25519 and secp256r1.
- DoQ and DoH over HTTP/3 offer QUIC version 2 beside version 1.
- Each transport runs each day against public resolvers, and against AdGuard's dnsproxy on the
  loopback.

Each transport needs a context and some lines in your build.
[docs/usage.md](docs/usage.md#encrypted-transports) has them, and
[`test/consumer/build.zig`](test/consumer/build.zig) is a package that builds each one.

## Performance

The charts compare cocuyo with c-ares, glibc's `getaddrinfo`, Go's resolver and
hickory-resolver. Each release tag draws them again on GitHub's `ubuntu-24.04-arm` runner, an Arm
Neoverse-N2 (design §16 decision 68). Each resolver runs on one core and asks one responder on the
loopback for the A records of 20,000 distinct names, so no cache answers. The dashed gray line
is UDP with no resolver: each query sent and its reply read on one socket. cocuyo is blue, and
each other resolver is gray, with its name beside it. Each value is the median of ten rounds. A bar's whisker is their range, and a line chart draws each round as a small
dot. [`bench/rivals/README.md`](bench/rivals/README.md) names each program, its version and the
options it does not keep at their defaults.

**Throughput**, in lookups a second, with 1, 16 and 128 lookups in flight. Higher is better.
cocuyo and c-ares send every query from one source port, and the others open a socket for each
query, as each does by default.

![Lines of the lookups a second of each resolver on one Neoverse-N2 core against 1, 16 and 128 lookups in flight, on log scales](https://raw.githubusercontent.com/c4milo/cocuyo/charts/throughput.svg)

**CPU time a lookup**, at 5,000 and 20,000 lookups a second. Shorter is better. The column at
the right gives each resolver's time over cocuyo's within each round: the median, then the range.

![Bars of the CPU time a lookup of each resolver, one panel for each of 5,000 and 20,000 lookups a second offered](https://raw.githubusercontent.com/c4milo/cocuyo/charts/cpu.svg)

**Peak memory** of the program, after 2,000 and 20,000 distinct names asked. Shorter is better.
cocuyo's cache has the octets of 8,192 answers, 2.38 MiB, and hickory-resolver keeps 8,192 answers
by default. c-ares states no limit on its cache, and Go and glibc keep none.

![Bars of the peak resident memory of each resolver's program, one panel for each of 2,000 and 20,000 names asked](https://raw.githubusercontent.com/c4milo/cocuyo/charts/memory.svg)

**Latency**: the p99 at each rate a resolver reached, with a bound of 1 ms. A cross marks the
first rate at which a resolver fell behind: it reached less than 95% of the rate in most rounds.
The chart stops below the first rate at which UDP with no resolver missed 1 ms, because there
the p99 measures the machine.

![Lines of each resolver's p99 latency against the rate offered, on log scales, with the bound of 1 ms](https://raw.githubusercontent.com/c4milo/cocuyo/charts/latency.svg)

Each operation against c-ares 1.34.8, in nanoseconds, on an Apple M1 Pro
([design §11](docs/design.md) has the method):

| Operation | cocuyo | c-ares |
| --- | --- | --- |
| Build a query for `example.com` with EDNS0 | 7.7 | 958.4 |
| Parse a response with one A record | 49.3 | 693.4 |
| Parse a CNAME and its A record | 185.1 | 1,084.1 |
| Parse 17 A records | 583.5 | 4,157.7 |

c-ares builds and frees heap objects for each message, and cocuyo copies into memory you sized
once.

Over a real ISP's log of 28 million questions, a cache of 1,024 entries for each client answers 49%
to 60% of the questions with no packet. That is at most 2 points under the best eviction policy
for the same memory ([`bench/README.md`](bench/README.md)).

## Security

cocuyo parses input from the network that no one authenticated. It reads a response only if each
of these holds, checked in this order:

1. Its length is between the 12-octet header and the largest message allowed.
2. Its transaction id is the one sent.
3. It came from the address and port the query went to.
4. It is a response to a standard query.
5. Its question is byte-identical to the one sent, letter case included.
6. Its DNS cookie matches the one its query carried, when it carried one (RFC 7873).

Three sources of entropy defend each query against spoofing: a 16-bit transaction id, the random
letter case of DNS-0x20, and a source port. cocuyo owns no socket, so it suggests a port and cannot
bind one. Two rules are yours to keep:

- **Send each query from the port it suggests.** A caller that sends each query from one socket
  keeps the entropy of the id and the case, and loses the entropy of the port.
- **When your address changes, call the engine's `reinit`, or build a new `Servers` table, with a
  new seed.** Each server cookie is then forgotten, as RFC 9018 §3 requires.

The parser checks each length against the end of the message before it reads, never recurses, and
never trusts a count field. A datagram that does not match never disturbs the lookup that waits for
the real one. [docs/usage.md](docs/usage.md#security-details) has the details of the letter case
and the cookies.

## How it is checked

Each check is broken on purpose to show that it catches what it should.
[`docs/mutations.md`](docs/mutations.md) records each mutation and the test that caught it.

- **Proofs.** The lookup's state machine is a Lean 4 model with proofs, and each transition the
  model reaches is replayed against the Zig code ([`spec/README.md`](spec/README.md)).
- **A model of the engine.** TLC checks a TLA+ model of the engine, and 24,000 of its walks are
  replayed against the engine on a deterministic twin of rotor.
- **Fuzzing.** The codec's fuzz target writes each record type whole or with one octet changed, and
  a record written whole must be read whole.
- **Other implementations.** 66 responses that real servers sent are compared, record for record,
  with dnslib's reading of them. Each transport runs each day against AdGuard's dnsproxy, and the
  encrypted ones against public resolvers.
- **Threads and coverage.** Two engines on two threads run under ThreadSanitizer in CI, and kcov
  measures the coverage of the library and the engine in the badge above.

## Compared with c-ares

cocuyo covers what c-ares does as a DNS client: each record type c-ares parses, its configuration
options, cookies, failover, the hosts file and a cache. It does not cover these:

- **The platform's own configuration.** c-ares also reads the macOS system configuration, the
  Windows registry and Android's settings. `cocuyo_system` reads `resolv.conf` and the hosts file.
- **A ready-made event loop.** c-ares ships one. cocuyo's engine runs on a rotor loop you own.
- **A C interface.** cocuyo is a Zig library, with no C header.
- **Windows.** The library depends on no platform. The engine runs on macOS and Linux alone, and
  `cocuyo_system` does not compile for Windows.
- **A socket bound to a network device by name.**

The cache is off until you give it memory, where c-ares's is on by default.
[docs/usage.md](docs/usage.md#porting-from-c-ares) says how to port a c-ares configuration.

## What it will not do

These are out of scope on purpose:

- **mDNS and zone transfers.** Neither is the job of a stub resolver.
- **nsswitch, NIS and internationalised domain names.**

DNSSEC validation left this list on 2026-10-31. Both stages of [design §25](docs/design.md) are
built, and each is off by default:

- **Stage A** relies on the AD bit of the server. Set `Config.authenticated_data` to `encrypted`
  to rely on it over DoT, DoH or DoQ, or to `always` for a validating resolver on the loopback.
- **Stage B** validates each answer in cocuyo, from trust anchors that you supply. cocuyo ships no
  anchor. `cocuyo.trust_anchors.parse` reads DS or DNSKEY records from text, a `cocuyo.KeyStore`
  holds them, and `cocuyo.validated_by` gives the table its validator. `cocuyo_dnssec` checks the
  signatures, over chapulin. It checks algorithms 8, 10, 13, 14 and 15, so a zone signed with 5, 7
  or 16 alone reads as `insecure`.

## Build and test

```bash
zig build test
```

That is the gate each change passes: the lint rules, the module-graph check, a build of a package
that depends on cocuyo, and each unit test. Other steps:

| Command | What it does |
| --- | --- |
| `zig build examples` | Build the examples into `zig-out/bin` |
| `zig build example-udp-blocking -- example.com` | Resolve a name over a blocking socket |
| `zig build example-udp-rotor -- example.com` | Resolve a name over rotor's event loop |
| `zig build example-addresses-rotor -- example.com` | Resolve the IPv4 and IPv6 addresses of a host with the settings of the system |
| `zig build example-cleartext-rotor -- [dnssec <anchors>] <name> <server>[:<port>] [udp \| tcp]` | Resolve over plain DNS through the engine |
| `zig build example-dot-rotor -- ...`, `example-doq-rotor`, `example-doh-rotor` | Resolve over DNS over TLS, over QUIC and over HTTPS |
| `zig build example-attached-rotor -- <server>[:<port>] <name>...` | Resolve on a loop that other work shares |
| `zig build example-threads-rotor` | Two engines on two threads, each on its own loop |
| `zig build spec`, `zig build tla` | The Lean proofs and each replay, and TLC over the engine model |
| `zig build bench`, `zig build bench-cares` | The microbenchmarks, and the comparison with the installed c-ares |
| `zig build bench-log -- <dataset.csv>` | The cache over a real DNS log |
| `tools/dot_live/run.sh`, `tools/doq_live/run.sh`, `tools/doh_live/run.sh` | The live checks against public resolvers |
| `tools/interop/run.sh`, `tools/dnslib/run.sh`, `tools/search_order/run.sh` | Each transport against dnsproxy, the codec against dnslib, and the search list against glibc, musl and c-ares |

## More

- [docs/usage.md](docs/usage.md): the rules a program that uses cocuyo must know.
- [docs/design.md](docs/design.md): the module graph, the state machine, the public API, the
  security rules, the named limits, each measurement, and each decision with the alternatives it
  beat.
- [docs/alternatives.md](docs/alternatives.md): the other DNS resolver libraries, with sources, and where
  cocuyo is weaker than each.
- [docs/rfcs/](docs/rfcs): the RFCs cocuyo is written from, unmodified.
- [CONTRIBUTING.md](CONTRIBUTING.md) states the bar a change meets. Report a vulnerability in
  private, as [SECURITY.md](SECURITY.md) says, and never in a public issue.

## License

cocuyo is licensed under the [Apache License, Version 2.0](LICENSE).
