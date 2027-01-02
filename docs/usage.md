# Using cocuyo

This document holds the rules a program that uses cocuyo must know. The [README](../README.md)
says what cocuyo is and shows its first calls. [design.md](design.md) gives the reason for each
rule.

- [How a lookup fails](#how-a-lookup-fails)
- [Many lookups at once](#many-lookups-at-once)
- [The engine over rotor](#the-engine-over-rotor)
  - [The addresses of a host](#the-addresses-of-a-host)
  - [Address lookups without blocking](#address-lookups-without-blocking)
- [The settings of the system](#the-settings-of-the-system)
- [Memory and configuration](#memory-and-configuration)
- [Encrypted transports](#encrypted-transports)
- [Security details](#security-details)
- [Porting from c-ares](#porting-from-c-ares)

## How a lookup fails

When a lookup fails, `failure.err` says how it ended, and `failure.cause` says why a server failed
it. The cause is the last such failure the lookup met. Its `server_index` names the server that
gave it, and its `what` is one of these:

- `.rcode`, a response's code. It is SERVFAIL, REFUSED, NOTIMP or BADVERS, FORMERR to a query
  without EDNS0, or a BADCOOKIE that moves the lookup to the next server.
- `.reason`, the reason that came with `on_tcp_failed` or `on_request_failed`:
  - `connect`: the connect failed.
  - `handshake`: the TLS handshake failed, or over DoQ the QUIC handshake.
  - `local`: no server took part, as when the system refused a socket or each connection slot
    held a lookup.
  - `closed`: a connection that was up failed, or a send on it.
  - `status`: over DoH, a response that holds no DNS message, such as a status that is not 2xx,
    or one whose header section does not fit `header_section_bytes_max`, 2,048 octets with 4
    for each line.
  - `reset`: over DoH or DoQ, the server reset the request's stream, or refused it.

The engine passes the reason at each failure it sees. If you own the sockets, pass it yourself.
Each reason fits some calls alone:

- `on_tcp_failed` before `on_tcp_connected`: `connect` or `local`, and `handshake` over TLS alone.
- `on_tcp_failed` after `on_tcp_connected`: `closed` alone.
- `on_request_failed`: any reason, but `connect` and `status` over DoH alone.

A reason that does not fit its call is a programmer error. An assertion stops it, and assertions
stay on in production. When you cannot tell what failed, pass `connect` before `on_tcp_connected`,
`closed` after it, and `closed` for a request (design §5, The cause of a failure).

The cause is null when no server failed the lookup. So `AllServersFailed` has a cause when the
lookup sent a query, and `Timeout`, where each try went unanswered, never has one. A failure that
the cache recalls sent no query, so it has no cause (design §16 decision 61). Another error can
carry a cause too: a name that does not exist after one server answered SERVFAIL. The examples
print it after the error, as `example.com: AllServersFailed (handshake from server 0)`.

## Many lookups at once

`Resolver` drives a table of lookups as one. It has one `poll` for the whole table, one deadline to
arm one timer, and one `on_datagram` call for each datagram received. It finds the lookup that each
datagram belongs to.

A datagram longer than the receive buffer arrives cut, and the kernel marks it as truncated. Give
that one to `on_datagram_cut`: the lookup that it matches asks the same server over TCP (design
§7).

## The engine over rotor

cocuyo works with any loop. This repository drives it with
[rotor](https://github.com/c4milo/rotor), a completion loop for Zig by the same author. rotor runs
on io_uring on Linux, on epoll where io_uring is refused, as in a container under Docker's default
security profile, and on kqueue on macOS.

- **One lookup over rotor.** [`examples/udp_rotor.zig`](../examples/udp_rotor.zig) drives the
  lookup of the blocking example over rotor's loop. It shows the three things a completion loop
  changes: a send is queued and completes later, one receive delivers each datagram, and replies
  arrive in buffers the loop picks. cocuyo cannot tell the two examples apart.
- **Many lookups over rotor.** The engine in [`io/`](../io) runs a whole `Resolver` over rotor:
  one UDP socket for each server with source-port rotation, one reused TCP connection for each
  server, one timer for each deadline, and a cache in front when you give it the memory for one.
  It is tested on a deterministic twin of rotor, and end to end over rotor on macOS and Linux.
- **Your loop.** The engine is the module `cocuyo_rotor`, whose type `Resolver` runs on a loop you
  own. Your build binds its `rotor` import to your rotor, and each event your loop hands out goes
  to the engine's `apply` first. [`test/consumer/`](../test/consumer) is such a package.
- **A reactor that your program owns.** Set `Options.reactor` to `.attached` and give `init` a place on
  your rotor reactor: `Reactor.shared()`, a scheduling group, and a task of yours. The engine then
  takes its own events, and your tick hands out none of them. It also reads the reactor's clock, in
  place of the `now_ns` that you pass. Tick the reactor once before `init`, because its clock is 0
  until then, and give each context a `monotonic_ns` of that clock. The engine schedules your task
  when a result is ready, and your task calls `take` until it gives null. Give the reactor space for
  `Resolver.loop_operations` more operations. To end the engine, call `deinit`, tick until
  `stopped`, and then call `close`. [`examples/attached_rotor.zig`](../examples/attached_rotor.zig) is
  such a program.
- **One engine for each core.** Each thread runs a loop and an engine of its own, with cache memory
  of its own. The threads share nothing but a `Config`, which is only read.
  [`examples/threads_rotor.zig`](../examples/threads_rotor.zig) runs two at once, and CI runs it
  under ThreadSanitizer too.

rotor is optional. A project that depends on cocuyo fetches nothing else, and only this
repository's examples and benchmarks fetch rotor.

### The addresses of a host

`HostResolver` resolves a host name to its IPv4 and IPv6 addresses, as `getaddrinfo` does. It reads
`/etc/resolv.conf` and the hosts file, queries DNS, and returns the addresses sorted by RFC 6724.

In `build.zig`, use the `cocuyo` dependency and the `cocuyo_rotor` lines of the
[quick start](../README.md#quick-start). Your program imports rotor too, so add
`exe.root_module.addImport("rotor", rotor.module("rotor"));`.

```zig
const std = @import("std");
const rotor = @import("rotor");
const HostResolver = @import("cocuyo_rotor").HostResolver;

// If your program has a reactor, add `HostResolver.loop_operations` to its operations instead.
const reactor_options: HostResolver.Reactor.Options = .{ .loop = .{ .operations = HostResolver.loop_operations } };
var reactor_memory: [HostResolver.Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: HostResolver.Reactor = undefined;
var resolver: HostResolver = undefined;

pub fn main(init: std.process.Init) !void {
    try reactor.init(&reactor_memory, &reactor_options);
    defer reactor.deinit();
    resolver.init(init.io, &reactor, .{});
    defer resolver.deinit();
    const addresses = try resolver.resolve("example.com", 10 * std.time.ns_per_s);
    for (addresses) |address| std.debug.print("{any}\n", .{address.slice()});
}
```

- **Waiting.** `resolve` ticks the reactor until it has the addresses or the time limit passes. The
  other libraries on the reactor continue in that time. Do not call it, or `deinit`,
  from a task of the reactor.
- **Events.** During `resolve` and `deinit`, the reactor must have no operation whose event goes to
  your program. These calls cannot return the event, so an assertion stops the program.
- **Memory.** The addresses are valid until the next `resolve`. Keep the resolver off a small stack,
  because its size is about 500 KiB.
- **Settings.** The first `resolve` reads the files. Later calls use the same settings, so the resolver
  does not see a later change of the files. `resolve` ignores `RES_OPTIONS` and `LOCALDOMAIN` unless
  you set `Options.environment`. To use other settings, set `Options.settings`. To query only the name
  as written, set `Options.use_search_list` to false.
- **Partial results.** If one of the A and AAAA queries fails, or has no answer at the time limit, the
  result has only the other family. `resolve` does not report this. To know it, use
  `start_address_lookup` and read `AddressInfo.partial`.
- **Errors.** `HostNotFound`: the name does not exist or has no address. `ServersFailed`: no DNS server
  returned a usable answer. `Timeout`: the time limit passed, and no address had arrived.
  `InvalidName`: the name is empty or breaks a rule of RFC 1035. `NoResources`: the system could not
  provide a socket, memory for the reactor or random octets, or the `udp_payload_bytes` of
  `Options.settings` is too large. `resolve` also returns the errors of
  [`cocuyo_system.read`](#the-settings-of-the-system).
- **One for each reactor.** Use one resolver for the life of the reactor. Each resolver that sends a
  query reserves two of the 16 buffer groups of the reactor, and rotor does not free them.

[`examples/addresses_rotor.zig`](../examples/addresses_rotor.zig) is a complete program.

### Address lookups without blocking

Use `start_address_lookup` of the engine to run several address lookups at the same time, or to tick
the loop yourself. It reads the hosts table first, then queries DNS with the search list.
`Config.lookups` can change that order.

In this example, your program defines `engine`, `loop`, `events`, `tick_ns` and `connect`. `settings`
comes from [`cocuyo_system`](#the-settings-of-the-system). The `null` argument selects both families.

```zig
var lookup: cocuyo.AddressLookup = undefined;
try engine.start_address_lookup(&lookup, &settings.hosts, "example.com", null, .{}, loop.now_ns());
while (true) {
    while (engine.take(loop.now_ns())) |result| {
        // Returns false when the result belongs to another lookup.
        _ = engine.process_address_result(&lookup, &result, loop.now_ns());
    }
    if (lookup.outcome() != null) break;
    const count = try loop.tick(&events, tick_ns);
    for (events[0..count]) |event| _ = engine.apply(event, loop.now_ns());
}
switch (lookup.outcome().?) {
    .answered => |info| connect(info.addresses),
    .failed => |failure| return failure.err,
}
```

- **Slots.** A lookup uses up to two slots of `Options.lookups`, one for A and one for AAAA. If they are not
  free, `start_address_lookup` returns `error.NoSlot`. For a name that is not valid, it returns another
  error, such as `error.LabelTooLong`.
- **Memory.** `lookup` contains the addresses. Do not move or free it while you use them. Do not free
  the hosts table before the lookup has an outcome.
- **Several lookups.** Pass each result to `process_address_result` for each unfinished lookup, until a
  call returns true.
- **Cancel.** Call `cancel_address_lookup`, then pass the remaining results to `process_address_result`. The
  outcome is `Canceled`. Do not use `cancel_all` for this. It cancels only the current queries, and
  the lookup can then start the next name of the search list.
- **Before `reinit`.** Call `cancel_address_lookup` for each address lookup and `cancel_all` for the
  others. Then process the results until `take` returns null.
- **With an `.attached` reactor.** Call `take` and `process_address_result` in your results task. Do not
  call `apply`.

## The settings of the system

The module `cocuyo_system` reads `/etc/resolv.conf`, `/etc/hosts` and the environment variables
`RES_OPTIONS` and `LOCALDOMAIN`. It needs no event loop, and your build binds nothing into it.

```zig
const std = @import("std");
const cocuyo_system = @import("cocuyo_system");

pub fn main(init: std.process.Init) !void {
    const storage = try init.arena.allocator().create(cocuyo_system.Storage);
    const settings = try cocuyo_system.read(init.io, init.environ_map, storage, .{});
    const config = &settings.config; // for each lookup
    const hosts = &settings.hosts; // for AddressLookup and NameLookup
    std.debug.print("{d} servers, {d} hosts entries\n", .{ config.servers.len, hosts.entries.len });
}
```

- **Memory.** `Storage` is about 250 KiB. The settings point into it, so keep it in place, and
  unchanged, while a lookup uses them.
- **Changes.** `read` reads each file once. To see a later change, call it again. Give it other
  memory if a lookup still uses the first settings.
- **The environment.** Pass null for a program that has more rights than the user who started it,
  such as a setuid program. The user chooses these variables.
- **Errors.** A file that does not exist is no error: the server is then the one on this computer,
  and the hosts table is empty. A file that exists and cannot be read gives
  `error.ResolvConfUnreadable` or `error.HostsUnreadable`.
- **Limits.** `read` takes at most 131,072 octets of each file, and drops a line that this limit
  cuts. It uses at most 256 lines of `resolv.conf`. It uses at most 4,096 lines and 1,024 entries of
  the hosts file. It ignores the rest and gives no error.
- **Other files.** The last argument names other paths, such as
  `.{ .resolv_conf = "/run/systemd/resolve/resolv.conf" }`.
- **macOS.** The files do not show the DNS servers of a VPN or of one interface
  ([design §14](design.md#14-what-cocuyo-sees-and-what-the-platform-resolver-sees)).

## Memory and configuration

- **Server waits.** A `Config` built by hand that sets `timeout_ns`, a server's wait until it has
  been measured, above 5 seconds raises `timeout_ns_max` as far. That cap on each wait defaults to
  5 seconds.
- **Cache size.** Give the cache a buffer of octets. `cocuyo.Cache.bytes_for(n)` is the size
  that keeps `n` answers, for `n` from 1 to 16,384: about 304 octets an answer, and 2.38 MiB for
  8,192. An answer of a few addresses fits in that share, also through one CNAME. A larger
  answer, such as a long TXT record, takes more of the buffer, so fewer answers fit. A longer
  buffer keeps more answers. `cocuyo.Cache.entries_valid` says whether a count you read at run
  time is one a cache takes.
- **Cache lifetime.** The memory must stay valid, and where it is, until the engine's `close`, or
  until a `reinit` gives the engine other memory or none. A `reinit` that fails at its sockets has
  still taken the memory you gave it. So never free that memory on that error: give it to the next
  `reinit`, or keep it until `close`. Each engine has its own.
- **Cache TTL.** The cache keeps no answer longer than `Config.cache_ttl_seconds_max`: an hour
  unless you set it, and seven days at most, the cap RFC 8767 §4 recommends.
  `cocuyo.Cache.ttl_seconds_max_valid` says whether a cap you read at run time is one a cache
  takes. cocuyo never reads the cap from a `resolv.conf`, which has no line for it.
- **No cache.** Give the engine `null` memory and it has no cache: each lookup goes to its servers.
- **Receive size.** The engine receives each datagram into a buffer that holds 1,856 octets of it,
  `dns.limits.udp_payload_bytes_max`. So `init` and `reinit` refuse a `Config.udp_payload_bytes`
  above it with `error.UdpPayloadTooLarge`, as RFC 6891 §6.2.3 asks. Such a call changes nothing.
  A refused `reinit` keeps the memory it held, so do not free that memory on this error. The memory
  you gave it is yours again. The default, 1,232, fits.

## Encrypted transports

The engine carries DNS over TLS, over QUIC and over HTTPS. A lookup's policy, failover and cache
stay as they are over UDP. What changes is the connection a query goes on.

### What each transport runs over

- **DNS over TLS** (RFC 7858) goes over a TCP connection, with
  [chapulin](https://github.com/c4milo/chapulin)'s TLS 1.3, through
  [colibri](https://github.com/c4milo/colibri)'s `tls` module, as a session behind an interface of
  cocuyo's.
- **DNS over QUIC** (RFC 9250) goes over colibri's QUIC, in the module `cocuyo_quic`, with the TLS
  session your build names. This repository's example and its daily checks name chapulin's QUIC
  mode, through colibri's `tls`.
- **DNS over HTTPS** (RFC 8484) goes through colibri's HTTP client, in the module `cocuyo_doh`. It
  tries HTTP/3 over QUIC first, and HTTP/2 or HTTP/1.1 over TCP when QUIC is not answered in time.
  A DoH server is named by its URI template.
- DoQ and DoH over HTTP/3 offer QUIC version 2 beside version 1, and run on version 2 when the
  server switches to it. A ticket from such a connection resumes in version 2.

### Authentication

- Each server is authenticated, strictly (RFC 8310): by the name its certificate must carry, by
  SPKI pins of its key, or by both. A server that cannot be authenticated is not asked.
- Set `Config.authenticated_data` to `encrypted` to rely on the AD bit of an encrypted server,
  which strict mode authenticated. `Answer.security` and `Failure.security` then say
  `authenticated` for what the servers validated, and `Failure.extended_error` says why a server
  failed (RFC 8914).
- Each hello offers the post-quantum hybrid X25519MLKEM768 (RFC 10024) beside x25519 and
  secp256r1, and the server selects one. Set `require_post_quantum` on a server's `Tls` or `Https`
  to offer the hybrid alone. A server that does not select it then fails the handshake, and the
  lookup moves to the next server.

### Contexts

- Each encrypted transport starts its sessions from a context you give the engine: `use_tls` for
  DoT, `use_quic` for DoQ, `use_doh` for DoH. A context carries your `stdx.crypto.Context`, which
  holds your CPU's features and your secure random source. It also carries the roots a named
  server's chain may end at, and the wall clock. DoQ's carries a stream for its connection IDs,
  seeded with 32 octets from your secure random source. The three examples each build one.
- The call is required, after `init` and before the first lookup that reaches a server of that
  transport. The engine has no context of its own. A lookup started against a DoT, DoQ or DoH
  configuration whose context was never set stops the program at an assertion, in each build.
  `has_context` says whether the engine has the context its configuration needs.
- The engine cannot check the clock, the features or the random source you give it. `reinit`
  keeps the contexts, and `init` forgets them. No context type has a default, so each field of one
  is written where it is built.

### The CPU and the random source

- Make the `stdx.crypto.Context` once, at start, with `stdx.crypto.init(features, random)`, from
  the stdx that colibri pins (colibri decision 175). `features` is `platform.CpuFeatures.detect()`.
  `random` is a `std.Random` over your secure random source, as `examples/cpu_text.zig` makes one
  over `io.randomSecure`. chapulin draws each handshake's random and its key shares from it.
- On arm64, set PSTATE.DIT on the thread that drives the engine, with
  `platform.set_data_independent_timing(features, true)`. stdx reads the bit at each session's
  start. On x86-64 stdx states the timing of each core from detection.
- Where the CPU has the AES instructions and a carry-less multiply, and on arm64 the bit is set,
  each hello offers TLS_AES_256_GCM_SHA384 and TLS_AES_128_GCM_SHA256, then
  TLS_CHACHA20_POLY1305_SHA256. Elsewhere each hello offers TLS_CHACHA20_POLY1305_SHA256 alone,
  and a server that holds only AES-GCM refuses it.
- The three examples detect the CPU this way (design §16 decision 48, as amended on 2026-11-26).
  Each says what it detected before its first lookup, and after each turn the suite its handshake
  chose:

  ```bash
  zig build example-dot-rotor -- dns.google 8.8.8.8 dns.google gts-root-r1.der gts-root-r4.der
  ```

### What your build binds

- A program that speaks DoT, DoQ or DoH depends on stdx too, at the commit colibri pins, and asks
  it as colibri does, with `.crypto = true`, so the image holds one stdx. Only cocuyo's own build
  requests stdx, for the examples, so a package that depends on cocuyo never fetches it through
  cocuyo. `zig build graph-check` fails when a module of the library reaches stdx, or when a
  module of the engine reaches it other than through colibri or `cocuyo_dnssec`.
- A program that validates binds the same stdx into the `stdx` import of `cocuyo_dnssec`, whose
  verifier reads chapulin through `stdx.crypto.dnssec`. It needs no colibri for that.
- cocuyo's library depends on none of them. The engine speaks TLS through a session interface,
  which this repository fills with chapulin's session in colibri's `tls`; QUIC through
  `cocuyo_quic`; and HTTPS through `cocuyo_doh`. A consumer that speaks DoQ or DoH binds colibri's
  one module, `colibri`, into the `colibri` import of each.
- The DoT session to name is `Session` of the module `chapulin`, in the `tls` option of
  `cocuyo_rotor`'s `Resolver`, as `examples/dot_rotor.zig` does. Your build binds colibri's one
  module into `chapulin`. The session's `io` is `cocuyo_rotor`, into which your build binds its
  rotor.
- `cocuyo_quic` takes its TLS as a type, in `Options.Session`, and the option has no default: a
  consumer that names no session does not compile. A session names the QUIC version it started
  in, `original_version`, and the connection starts in it. The session to name is the one over
  chapulin, `Session` of the module `chapulin_quic`, as `examples/doq_rotor.zig` does. Your build
  binds colibri's one module into `chapulin_quic` and into `cocuyo_quic`.
- [`test/consumer/build.zig`](../test/consumer/build.zig) has the lines for each module, and the
  gate builds that package.
- `cocuyo_quic` also exports `plain`, `Plain` and `server`, for tests: a session, the same session
  behind the option's interface, and a DoQ server over it. They encrypt nothing, authenticate
  nobody, and are never for a network.

### The daily checks

The encrypted transports are checked each day against public resolvers: Google, Cloudflare and
Quad9 over TLS, AdGuard and NextDNS over QUIC, and Google and Cloudflare over HTTPS.

- Each resolves twice, the second time over a connection that offers the first one's ticket.
- Each refuses a name its certificate does not carry, and a root its chain does not end at.
- Over TLS and QUIC a server known by its key alone resolves, and a wrong pin is refused. Each is
  asked for AAAA, MX, TXT and HTTPS records as well as A.
- Each transport, plain DNS over UDP and TCP among them, also runs each day against AdGuard's
  dnsproxy on the loopback, for addresses and for records of those four types and CNAME.
- Each handshake must run AES-GCM on a host whose system reports the AES instructions and a
  carry-less multiply, on arm64 with FEAT_DIT too, and ChaCha20-Poly1305 elsewhere. The one
  exception is an arm64 Mac whose system hides one of the three: there each run fails.

## Security details

The README lists the checks on each response, and the two rules a caller must keep. These are the
details behind them.

### Letter case

Some servers and forwarders echo the name in lowercase. The first such reply is still ignored, and
the lookup it answers waits out its deadline. That try is no sample of the server's latency, so the
server's wait does not rise for it. From then on that server is asked for each name in lowercase,
without the random case, until the engine's `reinit`, or a new `Servers` table for a caller that
drives lookups alone. Each other server keeps the random case. A server that changes the case any
other way cannot be told from an echo of another query, and needs `Config.mix_case` off.

### DNS cookies

A query carries a client cookie of its own until the server answers it with a server cookie. From
then on it carries the two together. A server that answers without cookies is sent none for five
minutes, then a fresh client cookie (RFC 9018 §3).

cocuyo does not see a change of your address, because it binds no socket. When your address
changes, call the engine's `reinit`, or build a new `Servers` table, with a new seed from a CSPRNG.

- The seed must be new. With the same seed, `reinit` draws the same fresh client cookies again,
  cookies those servers have already seen, which RFC 9018 §3 and §8.1 forbid.
- `reinit` needs the engine idle, so call `cancel_all` and take the failures first.
- Either way each server cookie is forgotten, so no cookie outlives the address it was used from,
  as RFC 9018 §3 requires.

## Porting from c-ares

The cache is where a c-ares user meets a difference.

- c-ares's query cache is on unless `ARES_OPT_QUERY_CACHE` turns it off with a TTL of zero, and
  `ares_init_options(3)` gives it a cap on the TTL and no size.
- cocuyo's cache keeps what fits in the buffer you give it and no more, and the engine has no
  cache until you give it the memory for one.
- Its cap on a TTL is `Config.cache_ttl_seconds_max`, an hour by default as c-ares's
  `qcache_max_ttl` is. A cap of zero is refused: no memory is how the cache is off.
- A `qcache_max_ttl` of zero in a configuration you port is yours to turn into `null` memory
  before it reaches a `Config`, whose `assert_valid` stops the program on it.

`ares_init` reads the files and the environment of the system itself. In cocuyo your program calls
[`cocuyo_system.read`](#the-settings-of-the-system).
