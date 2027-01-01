# cocuyo rules

cocuyo is a DNS resolver library in Zig, written from the RFCs, named for the firefly — and for
what Colombians call a car's hazard lights: a small light that shows the way while somebody else
does the walking. Home: github.com/c4milo/cocuyo.

It replaces c-ares. c-ares conflates two jobs, the DNS protocol and owning sockets, which is why
embedding it means bolting an event loop onto `ARES_OPT_SOCK_STATE_CB` and `ares_process`. cocuyo
owns the protocol and nothing else.

cocuyo is standalone. It names no consumer, never takes a decision that only makes sense inside
one, and nothing may depend on it in the other direction.

## Read before changing behaviour

- `REVIEW.md`, before you review a pull request or ask for a review: who reviews what, and what stops
  a merge.
- pepegrillo's `docs/performance/`, the method every performance change follows: `zig build
  guide` installs it, at the commit `build.zig.zon` pins, to `zig-out/docs/performance/`, whose
  `performance.md` is the entry point; then `docs/performance.md`, cocuyo's appendix to it: its
  instruments, its admission rule, its baselines and the pitfalls it has paid for.
- `docs/design.md` — the module graph, the state machine, the public API, the security rules, the
  named limits and the numbered build plan. Sections are cited by number in commits and comments
  ("§5 step 3"). §16 records decisions with the alternatives they beat: if you are about to do
  something §16 rejected, say so and stop, rather than reversing it in code.
- `docs/mutations.md` — every check, the mutation that breaks it, and the test that catches it.
- `spec/README.md` — the Lean models of `Lookup` and of the `getaddrinfo` walks, the TLA+ model of
  the engine, and the replays that check the code against them. A change to a transition of §5,
  or to a rule of §19 steps 13 and 14, changes the design, then the model, then the code, in that
  order, and never the model from the code.

## Non-negotiables

The architecture depends on every rule in this section.

1. **cocuyo owns no I/O.** No socket, no file descriptor, no poll, no thread, no timer. Every
   function that would block returns a value naming the I/O it wants. `tools/lint/io.zig` enforces
   it over `src/`; `examples/` is where a socket may appear, and it is not part of the library.
2. **No allocation.** The caller hands cocuyo its memory at init. No file in `src/` names an
   allocator, tests included. `tools/lint/heap.zig` enforces it.
3. **Assertions stay on in production**, roughly two per function, covering positive and negative
   space. Assertions are for programmer error only. Operational failures — a malformed response, a
   truncated message, a server that did not answer — return error values. A malformed response is
   the expected case, not a bug.
4. **Time and entropy are values the caller passes.** `now_ns` is a parameter on every entry point
   and must never decrease. The transaction id, the source-port hint and the 0x20 case pattern come
   from a generator seeded by the caller's `u64`, which must come from a CSPRNG and never from the
   clock. `tools/lint/determinism.zig` enforces that nothing in `src/` reads a clock or a global
   random source.
5. **Every limit is named** in its module's `limits.zig` with a doc comment saying why that
   number, and never written at the use site. A limit is a bound the code holds or checks. The
   module's `constants.zig` holds the protocol sizes and the defaults, and every other constant has
   a type where it is. Every loop and every queue is bounded. `tools/lint/magic_numbers.zig`,
   `tools/lint/typed_constants.zig` and `tools/lint/unbounded_loop.zig` enforce it.
6. **A bound is a check and an assertion both.** They are different claims: the check says the
   input was hostile and returns an error, the assertion says the code that already rejected the
   hostile input did its job. Every length is checked against the end of the message before the
   bytes are read, and no count field is ever a reason to read.
7. **Every RFC rule is cited by section, in the code.** A check that exists because an RFC
   demands it carries the RFC and the section in a comment on the line that does the checking, so
   a reader can go from any validation to the sentence that requires it. Cite the RFC that
   *states* the rule, not one that inherits it: the case-insensitivity rule is RFC 1035 §2.3.3 as
   clarified by RFC 4343, not RFC 4343 alone.
8. **Read the RFCs, never a summary and never another implementation's source.** The copies to
   read are in `docs/rfcs/`, unmodified from rfc-editor.org, with `docs/rfcs/SHA256SUMS` to show
   they stay that way, and `docs/rfcs/README.md` saying what each one is read for. Where cocuyo
   implements something no RFC states — DNS-0x20, `resolv.conf` — the code says what the source
   is instead of citing an RFC that does not say it.
9. **A cleanup is registered before what can fail.** A `defer` or an `errdefer` under a statement
   that can return leaves whatever the block took above it unreleased: the statement returns
   before the cleanup is registered. `tools/lint/defer_order.zig` enforces it, and
   `tools/lint/unreleased_acquire.zig` reads the other side of it: a socket opened with `try`
   that nothing releases, where a statement under it can still fail.
10. **Tests are proved by mutation.** A test must fail when the code it covers is broken. When you
   add a check, break it on purpose and confirm a test fails. Report `CAUGHT` or `NOT CAUGHT` per
   mutation in the body of the commit that adds the check, and keep the table in
   `docs/mutations.md`. A `NOT CAUGHT` means a test is missing: write it.

## Conventions

- Names spell words out: `message_bytes`, not `msg_sz`. `_bytes` and `_len` count bytes and `_max`
  names a limit. Protocol vocabulary stays as the RFC spells it: `qname`, `rdata`, `ancount`.
- Use the standard term. Before you name a thing, look up its term in an RFC, nginx, PostgreSQL or the
  operating system: `idle_timeout_ns`, and not `silence_ns`. Make up a word only when no term exists.
  The lint rule `standard-terms` refuses the words that it knows, and a review asks about each new
  name.
- Functions stay at cognitive complexity 15 or less, scored by `tools/cognitive_complexity.zig`.
  `test` blocks are scored under the same limit. Split the function or the test; never raise the
  threshold.
- A hand-written file stays at or under 500 lines, its tests included. Split it, and name each
  piece after the file it came from: `lookup.zig` becomes `lookup_poll.zig`,
  `lookup_response.zig`, keeping the original name as the entry point, so a directory listing
  groups the pieces under their origin. Four or more files sharing a prefix move into a directory
  named for it.
- Tests live in the file they test.
- Prose is active voice and plain words: short sentences, one idea each, terms defined before use,
  lists for list-like content, no metaphors. A number recalled rather than measured says so where
  it appears. Write it in ASD-STE100 Simplified Technical English too: descriptive sentences of 25
  words or fewer and procedural ones of 20 or fewer, one topic in each sentence, simple tenses, one
  word for one meaning, no -ing form used as a noun or a modifier, and no noun cluster of more than
  three words.
- Every Markdown file must render on GitHub as written: real list markers only, pipes inside a
  table cell escaped as `\|`, fenced code blocks with a language, no definition lists, no LaTeX.
  `tools/lint/markdown.zig` checks it over `docs/`, `README.md`, `spec/README.md`,
  `CONTRIBUTING.md`, `REVIEW.md`, `SECURITY.md` and this file.

### Commits

- Conventional Commits: `type(scope)!: description`, with the scope and the `!` optional. The type
  is one of `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, and a scope
  is a module of §2 or a directory of code beside them: `core`, `wire`, `resolver`, `config`,
  `cache`, `dnssec`, `sim`, `io`, `bench`, `examples`.
- The description is imperative, starts lowercase, and ends without a period: `add the name
  decoder`, never `Adds the name decoder.` The subject line stays at or under 72 columns.
- One blank line before the body. A body line stays at or under 100 columns, and the body stays at
  or under 3 paragraphs and 100 words. The diff shows the what, so the body says why, and carries
  the mutation results for any commit that adds or changes a check.
- **No `Co-Authored-By` trailer.** The trailer block is the final run of `Key: value` lines naming
  `Signed-off-by`, `Reviewed-by`, `Refs` or `Closes`, and counts against neither limit.
- **No AI tool is named in a commit message or a pull request description.** Neither carries a
  `Claude-Session` trailer or a "Generated with" line. The owner ruled it on 2026-11-21, and the
  rule overrides a tool or a harness that asks for one.
- `tools/commit_lint.zig` configures pepegrillo's linter to check all of the above. `zig build
  hooks` once after cloning points `core.hooksPath` at `.githooks/`, whose `pre-push` refuses a
  push whose commits break a rule, or whose tree
  fails `zig build pre-push`: the format and the lint. `zig build lint-commits` runs the check of the
  messages by hand.
- Stage by explicit path. Never `git add -A` and never `git add .`
- **A comment, a review, a reply or an issue that a session posts on GitHub names no AI tool.**
  The one exception is a cloud session whose harness ends each comment with such a line: that
  session posts its comment with the line.

## Layout

- `build.zig` stays short: build options and the module graph. Helpers live in `build/`.
- `src/<module>/` is one Zig module per module of §2, declared in `build/modules.zig` with its
  imports listed, so the dependency direction is enforced by the build rather than by review:
  `core` imports nothing, `wire` reads `core`, `resolver` reads `core` and `wire`, `config` reads
  `core` alone, `cache` reads `core` and `wire` and never `resolver`, `dnssec` reads `core` and
  `wire` and holds no cryptography, and `sim` reads the first three and `dnssec`. `resolver` cannot reach `config`, and `zig build graph-check` compiles a fixture to show
  the compiler rejects it. Its second part (`build/graph_check_packages.zig`) walks each module's
  imports at any depth: `src/` reaches neither colibri nor stdx, and `io/` reaches stdx only
  through colibri or in `cocuyo_dnssec`. The tests of `io/` alone also reach it through
  `tools/crypto_context.zig`, which makes their `stdx.crypto.Context`, and no registered module may
  reach that module (design §16 decision 48, as amended on 2026-11-26).
- `io/` holds the engine of §19 step 13, outside `src/` because it owns sockets. It reads
  `cocuyo` and a `rotor` import the build binds to `sim`, so `zig build test-io` runs it on the
  twin, and to rotor itself for `zig build bench-cares` alone. It is exported as `cocuyo_rotor`,
  whose type is `Resolver`, into the caller's loop: the consumer binds its `rotor` import
  (design §24). One engine runs on each loop and one loop on each core, and nothing is shared
  between them. `io/io_quic.zig` and the files beside it are `cocuyo_quic`, colibri's QUIC under
  the engine's request interface: a module of its own, whose `colibri` import a consumer that
  speaks DoQ binds to colibri's one module, so `cocuyo_rotor` never imports colibri.
  `io/io_chapulin_quic.zig` is `chapulin_quic`, the session over chapulin that a `cocuyo_quic`
  connection names, whose `colibri` import a consumer that speaks DoQ binds the same way (design
  §16 decision 38, as amended). `io/io_chapulin.zig` is `chapulin`, the DoT session over chapulin
  that `cocuyo_rotor`'s `Options.tls` names, whose `io` is `cocuyo_rotor` and whose `colibri`
  import a consumer that speaks DoT binds to colibri's one module (design §16 decision 38, as
  amended for §17 question 64). `io/io_doh.zig` is `doh`, the
  DNS half of DoH: the URI template, the reading of a response and their limits.
  `io/io_doh_channel.zig` and the files beside it are `cocuyo_doh`, colibri's `client.ConnectionPool`
  under the engine's DoH interface, whose `colibri` import a consumer that speaks DoH binds to
  colibri's one module (design §16 decision 33). Its tests run colibri's server under the TLS
  identity in `io/testdata/`, a test's own, valid from 2026 to 2126. `io/io_dnssec.zig` is
  `cocuyo_dnssec`, the DNSSEC verifier over chapulin, whose `stdx` import a consumer that
  validates binds to the stdx that colibri pins, with colibri's options (design §16 decision 35,
  as amended on 2026-12-10; §25 step 10). `io/io_system.zig` is `cocuyo_system`, which reads
  `/etc/resolv.conf`, the hosts file, `RES_OPTIONS` and `LOCALDOMAIN` through `std.Io`, with no
  event loop and nothing for a consumer to bind (design §16 decision 71).
- Each module owns its `limits.zig` and its `constants.zig`. A limit two modules share lives in
  `src/core/limits.zig`, and a protocol size or a default two modules share in
  `src/core/constants.zig`.
- `examples/` holds worked examples, `bench/` the microbenchmarks, `docs/` the design set, and
  `tools/` developer tooling that is never linked into the library. `test/` holds fixtures that
  are whole packages of their own rather than files of this one: `test/consumer/` depends on
  cocuyo the way a consumer does, and it sits outside every linted directory because a nested
  build leaves packages beside it. `bench/` is outside the module
  graph and may read a clock; it is linted and formatted like `src/`, and it gets a module graph
  of its own at ReleaseSafe from `build/bench.zig`. Its programs `bench`, `bench-cares`,
  `bench-rivals-client` and `bench-rivals-responder` export a `memset` of their own on Linux under
  Zig 0.16 (`bench/memset.zig`); `bench/count.zig` exports none, and nothing under `src/` or `io/`
  ever does. `bench/rivals/` holds the Go and Rust clients of the comparison with four other
  resolvers, and its two scripts.
- `spec/lean/` holds the Lean models of design §5 and of §19 step 14, and the lookup's
  proofs, a Lake package of its own that pepegrillo's `lean` tool builds (`tools/lean.zig`).
  `spec/tla/engine/` holds the engine model in TLA+, which TLC checks and walks (design §16
  decision 24). `tools/spec_replay/` holds the Zig replays that drive `Lookup` and the engine down
  the models' transcripts, the engine's over the twin in manual mode, wired by `build/spec.zig`.

## Ask before

- Changing a named limit or the public API.
- Adding a dependency. The library has none and is meant to keep it that way. pepegrillo is a ruled
  dependency of the tools, approved by the owner on 2026-09-21: `build.zig.zon` pins it by hash as a
  lazy dependency, the tools import it, and it is never linked into the library. colibri is a ruled
  dependency of `cocuyo_quic`, `cocuyo_doh`, the engine's tests and the DoT and DoQ sessions,
  approved by the owner on 2026-09-25 (design §16 decision 29), for the sessions on 2026-09-27
  (decision 32) and for `cocuyo_doh` on 2026-09-28 (decision 33): `build.zig.zon` pins it by hash as
  a lazy dependency, only the root build requests it, and nothing under `src/` imports it.
  `test/consumer/build.zig.zon` pins it at the same hash, so that `zig build consumer-check`
  builds a consumer of `chapulin_quic` and of `chapulin` (design §17 question 65). AdGuard's
  dnsproxy is a ruled dependency of the interop check alone, approved by the owner on 2026-09-25
  (c4milo/cocuyo#16): the `interop` workflow fetches a pinned release and checks its SHA-256, and
  nothing builds, links or imports it. kcov is a ruled tool of the coverage job alone, approved by
  the owner on 2026-09-26: CI builds a pinned release, checked by its SHA-256, and nothing links or
  imports it. valgrind is a ruled tool of the instruction check alone, approved by the owner on
  2026-09-30: CI's Linux job installs Ubuntu's package, and nothing links or imports it. dnslib's
  test responses are ruled data of the dnslib check alone, approved by the owner on 2026-09-26
  (c4milo/cocuyo#22): `tools/dnslib/run.sh` fetches them at a pinned commit and checks their tree
  id, and nothing builds, links or imports them. chapulin reaches cocuyo through colibri since
  2026-09-27 (decision 32): colibri's `tls` module carries its objects at the commit colibri pins,
  and cocuyo pins no chapulin of its own. Since 2026-12-10 `cocuyo_dnssec` reads chapulin's DNSSEC
  calls from `stdx.crypto.dnssec`, the same objects (decision 35, as amended). stdx is a ruled
  dependency of the DoT, DoQ and DoH examples, approved by the owner on 2026-10-20 (design §16
  decision 48 as amended), and of `cocuyo_dnssec`, approved on 2026-12-10 (decision 35 as
  amended):
  `build.zig.zon` pins it by hash as a lazy dependency at the commit colibri pins, and only the
  root build requests it. `zig build graph-check` fails when a module of `src/` reaches it, or a
  module of `io/` reaches it other than through colibri, in `cocuyo_dnssec` or, for the tests,
  `tools/crypto_context.zig`.
  hickory-dns's DNSSEC conformance suite is a ruled dependency of the conformance check alone,
  approved by the owner on 2026-11-03 (c4milo/cocuyo#59, design §25 step 17), with Docker and a
  Rust toolchain in its one CI job: `tools/conformance/run.sh` fetches it at a pinned commit and
  checks its tree id, and nothing in the library builds, links or imports it.
  Go, Rust, hickory-resolver and glibc's `getaddrinfo` are ruled dependencies of the comparison
  with four other resolvers alone, approved by the owner on 2026-12-10 (design §16 decision 68),
  beside c-ares. `bench/rivals/go/go.mod`, `bench/rivals/hickory/rust-toolchain.toml` and its
  `Cargo.lock` pin them, only `bench.yml` builds them, and nothing in the library or the engine
  links them.
- Weakening an assertion or a check to make a test pass.
- Adding anything §1 puts out of scope: mDNS, zone transfers, nsswitch, IDN, the platform resolver
  configuration of §14. DNSSEC validation was decided in on 2026-10-31: both stages of design §25,
  each off by default. DoT and DoH were decided in on 2026-09-23: DoT in the
  engine, over rotor with chapulin's non-blocking record transport, strict by default (RFC 8310);
  DoH's DNS half in `src/`. DNS over QUIC (RFC 9250) joined the same day, its DNS half in `src/`
  too. Since the owner's ruling of 2026-09-25 both are carried by the engine over colibri: DoQ
  over its QUIC with chapulin's QUIC mode (design §24), and since 2026-09-28 DoH over its
  `client.ConnectionPool` (decision 33). Since 2026-09-27 DoT's TLS goes through colibri's `tls` too
  (decision 32). The library in `src/` depends on
  nothing; the engine may use colibri, and colibri's library never uses cocuyo. The cache (§18)
  and the gap with c-ares (§19: every record type, cookies, the hosts file, failover, the engine
  over rotor) were decided in on 2026-09-22; what §19 lists as out stays out.

## Commands

- Build: `zig build`. `-Drelease` builds ReleaseSafe; ReleaseFast and ReleaseSmall are not offered,
  because assertions stay on.
- Lint: `zig build lint` — the cognitive-complexity score over `build.zig`, `build/`, `src/`,
  `tools/`, `examples/`, `bench/` and `io/`, then the `tools/lint` rules (heap, io, determinism,
  unbounded-loop, relative-import, markdown, file-length, magic-numbers, defer-order,
  unreleased-acquire, global-state, typed-constants, standard-terms) over the tree and over a canary tree that
  holds one violation of each, so a rule that stopped checking fails the build. Last,
  `tools/lint_coverage.zig` requires every tracked file a rule or the score reads to be under a
  directory it walks or handed to it by name, `test/`'s fixtures apart, so a directory left off
  the list fails too.
- Test: `zig build test` — the lint, the format check, the graph check, the consumer check, the
  README check, the every-field check, the hook check, the fill check, then every module's unit
  tests, the DoT and DoQ
  sessions' tests and a build of their examples, and the tools' own tests. Every change passes it
  before it is committed. `zig build test-<module>` (`test-core`, `test-wire`, `test-resolver`,
  `test-config`, `test-cache`, `test-dnssec`, `test-sim`, `test-cocuyo`, `test-io`, `test-doh`,
  `test-cocuyo_quic`, `test-cocuyo_doh`, `test-cocuyo_dnssec`, `test-cocuyo_system`, `test-chapulin`,
  `test-chapulin-quic`),
  `zig build test-examples` and `zig build test-tools` run one target's tests with nothing else in
  the graph, which is what a mutation is measured against. `zig build consumer-check` alone builds
  `test/consumer/`, the package that depends on cocuyo the way a consumer does, with `cocuyo_rotor`
  over a rotor of its own, and `chapulin_quic` and `chapulin` over a colibri and a stdx of its
  own, each pinned where `build.zig.zon` pins it. It requires the same package to fail when it reaches for
  a module the surface does not export (design §20, §24). `zig build readme-check` alone builds
  every Zig block of README.md, each under the `<!-- readme-check: ... -->` marker that names its
  harness in `tools/readme_check.zig`, and runs the quick start. A new block brings its marker and
  harness.
- Every field: `zig build every-field` requires each field of a `Config` and of the engine's
  `Options` in each literal of the README, `examples/` and `test/consumer/` that builds one
  (design §20, Every field). `tools/every_field.zig` lists the literals, and a file that builds
  one more fails. A test keeps the defaults. `zig build test-every-field` runs the check's own
  tests alone.
- Fills: `zig build fill-check` compiles the library's hot paths, and the engine's over rotor,
  ReleaseSafe for x86-64 Linux and arm64 macOS, and requires their code to call `memset` or `bzero`
  exactly as often as `tools/fill_check/fill_check.zig` knows it does (c4milo/cocuyo#35): a new
  fill fails it, and so does a fill gone that the list still names. The benchmark programs' own
  `memset` must call none.
- Instructions: `zig build instructions` holds each case of `bench/count.zig` to the instructions
  one operation takes, in `bench/instructions.zon`, through pepegrillo's `instructions` tool under
  cachegrind (`tools/instructions.zig`). cocuyo's half of a validation is a program apart,
  `bench/count_dnssec.zig`, against `bench/instructions_dnssec.zon` (`tools/instructions_dnssec.zig`),
  so the validator's code moves no count of the codec. It needs valgrind, so it runs on Linux; CI's Linux job runs
  it, and prints the counts as they stand when they move. `zig build instructions-rewrite` writes
  them anew, in a commit that says why they moved.
- Guide: `zig build guide` installs pepegrillo's `docs/performance/`, the method every
  performance change follows, at the commit `build.zig.zon` pins, to `zig-out/docs/performance/`;
  its `performance.md` is the entry point. `docs/performance.md` is cocuyo's appendix to it.
- Bench: `zig build bench` — the microbenchmarks of design §15 step 7, built ReleaseSafe
  whatever `-Drelease` says. `zig build test` compiles the bench and runs the harness's own tests,
  so it cannot rot. A number goes into design §11 with the machine, the command and the date, or it
  does not go in.
- Comparison: `zig build bench-cares` — the same two operations against the installed c-ares,
  found under `-Dcares=<prefix>` (a Homebrew prefix by default), then end to end: both stacks
  against one responder process on the loopback, cocuyo's side being the `io/` engine over rotor,
  built privately for the bench (`bench/end_to_end/`). rotor is asked for its ReleaseSafe build,
  since a rotor asked for no mode builds Debug, and the build refuses the comparison over any other
  rotor (`build/modules.zig`). It links libraries the gate must not
  require, so it and its tests (`zig build test-cares`) run only when asked. The numbers go in
  design §11 beside cocuyo's, with the c-ares version the binary prints.
- Rivals: `python3 bench/rivals/run.py [--rounds <n>] [--port <port>] [--stacks <a,b>] <out.json>`
  measures cocuyo, c-ares, glibc's `getaddrinfo`, Go's resolver, hickory-resolver and the floor, raw
  UDP with no resolver, against one responder, and `python3 bench/rivals/chart.py draw <out.json>
  <folder>` draws the README's charts (design §16 decision 68, `bench/rivals/README.md`). `zig build
  bench-rivals -Dcares=<prefix>` runs the Zig client's tests, then builds it and the responder. It
  needs Go and cargo too, and on Linux `taskset`. glibc's client runs only on Linux with `--port 53`
  and `sudo -n`, and Go's runs in the same namespace there. It runs ten rounds.
  `.github/workflows/bench.yml` runs it on each `v*` tag on GitHub's `ubuntu-24.04-arm` runner and
  writes the charts to the branch `charts`; no number from another machine is published. `run.py
  --test` and `chart.py --test` check the two scripts, and CI's `engine` job runs them. `bench.yml`
  also runs `go test` in `bench/rivals/go` and `cargo test` in `bench/rivals/hickory`.
- A reactor of the program's: `zig build test-io-rotor` runs the tests of an `.attached` engine on a rotor reactor,
  over the loopback, because the twin has no reactor (design §16 decision 70). The gate runs it.
  `zig build example-attached-rotor -- <server>[:<port>] <name>...` resolves on a reactor beside a
  timer of the program's.
- Threads: `zig build example-threads-rotor` runs two engines on two threads of one image, each
  on its own rotor loop, against a responder on the loopback (design §24 step 6); CI runs it on
  Linux, and a developer runs it on a Mac. With `-Dsanitize-thread` (Linux) it is built with every module under
  ThreadSanitizer, and runs after a planted race is reported, as `test-cares` does.
- Model: `zig build spec` — the Lean proofs of `Lookup` and the pins on the axioms they rest on,
  then every transition the lookup model reaches, the engine's walks TLC takes, and every
  transition of the `getaddrinfo` walks, replayed against the code (spec/README.md has the
  counts). It needs `lake` at the version `spec/lean/lean-toolchain` pins and Java, so it runs
  only when asked and in CI's `spec` job; `zig build test` replays the committed slices without
  either. `zig build spec-lean` is the Lean half alone. `zig build spec-engine` is the engine's
  part alone; with `-Dengine-walks=<file>` it replays walks written before, which is how an
  engine mutation is measured.
- Mutations: `zig build mutations -- <engine|lookup|address|lean> [--walks <file>]
  [<id>|<section>/<id>...]` runs the mutations of `tools/mutations/<set>.zon` again, each against
  the check it names, after running each check once with nothing mutated. For the engine it names
  the walks to pick when the model changes, and it needs Java for TLC's full run.
- TLA+: `zig build tla` — TLC over every model under `spec/tla/`, each configuration with the
  verdict its header expects, through pepegrillo's `tla` tool (`tools/tla.zig`), which pins TLC
  by SHA-256 and fetches it once. It needs Java 11 or newer, so it runs only when asked and in
  CI's `tla` job, which checks every configuration but those whose header says `\* nightly:`;
  the `tla-nightly` workflow checks them all once a day. `zig build tla -- <configuration>...`
  checks those alone, and `zig build tla -- walks <seed> <walks> <depth> [--pick <file>
  <walk>...]` writes the engine's walks instead.
- DNS over TLS: the session runs over colibri's `tls.record.Client`, whose module carries
  chapulin's record-mode object (`build/dot.zig`). `zig build test-chapulin` runs the
  session's tests and `zig build example-dot-rotor` resolves over DoT; the gate runs the tests
  and builds the example. `tools/dot_live/run.sh` runs the live check of design §21 step 6,
  which needs the network, and the `dot-live` workflow runs it once a day on Linux.
- DNS over QUIC: the session runs over colibri's `tls.quic.Client`, whose module carries
  chapulin's QUIC object (`build/doq.zig`). `zig build test-chapulin-quic` runs the session's
  tests and `zig build example-doq-rotor` resolves over DoQ through colibri; the gate runs the
  tests and builds the example. `tools/doq_live/run.sh` runs the live check of design §24 step
  4, against AdGuard and NextDNS, and the `doq-live` workflow runs it once a day on Linux.
- Interop: `tools/interop/run.sh <dnsproxy>` runs plain DNS over UDP and TCP, DoT, DoQ, and DoH
  on HTTP/3 and on HTTP/2 against AdGuard's dnsproxy on the loopback, with certificates of its own
  and no network: names at once, resumption, the version DoH came up on, the certificate checks
  and pins, and records beyond A, which `tools/interop/zone.zig` serves as dnsproxy's upstream.
  The `interop` workflow runs it once a day on Linux.
- The CPU: the DoT, DoQ and DoH examples detect the CPU's features through stdx, set PSTATE.DIT on
  arm64, and make the `stdx.crypto.Context` of their TLS sessions (design §16 decision 48, as
  amended on 2026-11-26). The live checks and the interop check run each encrypted server once,
  and `tools/cpu_suite/suite.sh` says which suite each run must reach on the host.
- Conformance: `tools/conformance/run.sh [forwarder | resolver | all]` runs hickory-dns's DNSSEC
  conformance suite against `tools/conformance/forward.zig`, which `zig build
  conformance-forward` builds (design §25 step 17). It needs Docker, a Rust toolchain and the
  network. Each test passes or `tools/conformance/expected.txt` names it with its reason. The
  `conformance` workflow runs it once a day.
- Plain DNS through the engine: `zig build example-cleartext-rotor -- [dnssec <anchor file>]
  <name>[/TYPE][,...] <server>[:<port>] [udp | tcp]`, which the interop check drives.
- The DNSSEC word: `dnssec <anchor file>`, first, before the names in the four engine
  examples, validates each lookup from the file's DS or DNSKEY records over chapulin's verifier
  (`examples/trust_text.zig`, design §25 step 15).
- dnslib: `tools/dnslib/run.sh` fetches dnslib's captured responses at a pinned commit and runs
  `zig build dnslib-check` over them, which compares the codec's reading of every record with
  dnslib's. It needs the network, so CI's `dnslib` job runs it and the gate runs only its tests.
- DoH: `zig build example-doh-rotor` resolves over DoH through `cocuyo_doh`, colibri's channel,
  on HTTP/3, or on HTTP/2 or HTTP/1.1 over TCP, given a URI template; `tools/doh_live/run.sh` runs
  the live check of design §24 step 5, against Google and Cloudflare. The `doh-live` workflow runs
  both once a day on Linux.
- Coverage: `zig build coverage` runs every module's tests and the model replays' under kcov,
  which needs Linux, and writes `zig-out/coverage/`: a table, the README's badge and kcov's HTML,
  test code left out (`tools/coverage.zig`). It fails under the floor that file names. CI's
  `coverage` job runs it and pushes the badge to the `badges` branch.
  `zig build coverage-binaries -Dtarget=<arch>-linux-gnu` installs the test binaries alone, for
  kcov in a Linux container on another host.
- Fuzz: `zig build test` runs both fuzz targets' gates, the codec's (`src/wire/fuzz/`) and
  the text parsers' (`src/config/fuzz/`). `zig build fuzz -- [--text] --seed <hex>` runs one
  seed and prints what it built; `zig build fuzz-gate -- [--text] [<count> [<first>]]` runs a
  range, ReleaseSafe.
- Orders: `zig build test` runs the order check of `src/sim/sim_orders.zig` over seeds 0 to 63:
  four validating lookups whose walks share zones, their replies handed back in an order a seed
  chooses, each one required to end as it ends alone. `zig build orders -- [<count> [<first>]]`
  runs a range, 65,536 by default, ReleaseSafe. CI's Linux job runs it on every push, and the
  `orders-nightly` workflow runs a new range each day.
- Format: `zig build fmt`, which the gate runs too, or `zig fmt build.zig build src tools examples
  bench io` to rewrite what it refuses.
- Commit messages: `zig build hooks` once after clone; `zig build lint-commits` by hand.

## Where work is tracked

- Open work, known bugs and later steps are GitHub issues on github.com/c4milo/cocuyo. This
  file holds rules, layout and commands, and never a log of what is done or next.
- docs/design.md names each step of the plan with the check that proves it (§15, §19, §21,
  §22), docs/mutations.md records what each step's checks were broken against, and §17 holds
  the questions the owner has not answered.
