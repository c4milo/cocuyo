# cocuyo against four other resolvers

The README's charts compare cocuyo with c-ares, glibc's `getaddrinfo`, Go's resolver and
hickory-resolver. The owner ruled the comparison on 2026-12-10, as design §16 decision 68. Design
§11, "Against four other resolvers", states the method.

## The programs

| Resolver | Program | Version |
| --- | --- | --- |
| cocuyo | `bench-rivals-client cocuyo`: the engine over rotor, on one thread | the commit measured |
| c-ares | `bench-rivals-client c-ares`: c-ares with its event thread | 1.34.8, built by `bench.yml` |
| glibc `getaddrinfo` | `bench-rivals-client getaddrinfo`: one thread for each lookup in flight | the runner's glibc |
| Go's resolver | `go/`: `net.Resolver` with `PreferGo` | `go/go.mod` |
| hickory-resolver | `hickory/`: `Resolver` on Tokio's runtime | `hickory/Cargo.lock` |
| UDP, no resolver | `bench-rivals-client floor`: raw queries on one socket, on one thread | the commit measured |

The floor is not a resolver. It sends each query and reads its reply on one UDP socket, on the
schedule each resolver runs, so each chart shows what the kernel, the responder and the machine
cost alone.

Each resolver keeps its defaults, with three exceptions that each client states:

- Each one asks the responder alone, and reads no hosts file. Go reads `nsswitch.conf` to know
  this, so Go runs in glibc's namespace (see "Run it").
- cocuyo's cache has `Cache.bytes_for(8192)` octets, 2.38 MiB, the octets of 8,192 answers.
  cocuyo has no default, because its caller hands it the cache's memory. 8,192 is
  hickory-resolver's default `cache_size`, in answers. c-ares keeps each answer up to an hour,
  and its documentation states no limit on the count. Go and glibc keep no cache.
- cocuyo and c-ares send every query from one source port, which is their default. Go,
  hickory-resolver and glibc open a socket for each query, which is theirs.

Each client waits for a lookup's due time in its own runtime, so no client waits on another's
timer:

- cocuyo waits in rotor's loop, and the floor in `ppoll`.
- c-ares's thread that sends sleeps in `nanosleep`. While the most lookups are out, it sleeps on a
  futex that c-ares's callback wakes, so it does not take the core from c-ares's event thread.
- Each of glibc's threads sleeps in `nanosleep`. The row starts once each thread exists.
- Go waits on a `timerfd` that Go's poller reads, and hickory-resolver on a `timerfd` that Tokio's
  reactor reads. Go's timers and Tokio's count whole milliseconds, and a `nanosleep` would hold the
  only core from the goroutines or tasks that read replies.
- The Zig client and hickory-resolver's set their timer slack to 1 ns, because Linux lets a
  sleep end up to 50 µs late. A `timerfd` fires with no slack, so Go's client needs none.

`bench-rivals-responder` answers each query with one A record. On Linux it reads and answers 64
datagrams in each call. `zig build bench-rivals -Dcares=<prefix>` runs the Zig client's tests, then
builds it and the responder. The Zig client links c-ares and glibc, and no module of cocuyo's
library or engine links either.

Each client takes the same arguments and prints one line of JSON:

```sh
<client> <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>
```

- A period of 0 keeps `in_flight` lookups out at each instant. Any other period makes lookup `i`
  due at `i × period_ns`, with at most `in_flight` out.
- The warm-up and the measured row each build a resolver of their own.
- The line gives the lookups, the time, the failures, p50, p99, p99.9 and the maximum latency,
  the p99 of how late a lookup started, the CPU time of the process, and the library's version.
  It also gives the program's peak resident memory: `VmHWM` on Linux, because `ru_maxrss` keeps
  the peak of the process before its `exec`.
- On Linux the line gives the CPU time of process `responder_pid` over the measured row,
  `responder_ns`, from its `schedstat`. A pid of 0 names no process.

`run.py` runs three kinds of row, each in ten rounds:

- `closed`: 1, 16 or 128 lookups in flight, each due when the row begins, for throughput.
- `rate`: 5,000 to 640,000 lookups a second offered, with at most 128 in flight, for latency and
  CPU time. A row lasts 2 s, with at least 20,000 lookups. Once a client falls behind a rate in a
  round, it runs no higher rate in that round.
- `names`: 2,000 or 20,000 distinct names asked one at a time, with no warm-up, for memory.

A latency in a `closed` or `names` row is the time since the row began, so the file keeps none.
Each row also records the share of its core the responder used, `responder_busy`.

No process keeps a core awake. On a machine whose idle core wakes slowly, the floor's p99 is over
1 ms, and `chart.py` does not draw the latency chart. A spinner of the lowest priority on the two
cores made each round trip about 25 times slower (design §16 decision 68).

## Run it

1. Run `python3 bench/rivals/run.py --test` and `python3 bench/rivals/chart.py --test`.
   Run `go test ./...` in `go/` and `cargo test --release --locked` in `hickory/`.
2. Run `python3 bench/rivals/run.py [--rounds <n>] [--port <port>] [--stacks <a,b>] rivals.json`.
3. Run `python3 bench/rivals/chart.py draw rivals.json charts`.

`run.py` needs Zig, Go, cargo and c-ares, named by `--cares` or `CARES_PREFIX`, and on Linux
`taskset`. glibc's client runs only on Linux with `--port 53`, because `resolv.conf`
names no port. It runs through `sudo -n unshare --mount`, in a namespace whose `resolv.conf` names
the responder and whose `nsswitch.conf` names DNS alone. Go's client runs in the same namespace.

`chart.py draw` writes four SVGs, their values in `rivals.json`, and a table in `summary.md`.
`chart_values.py` holds the values and the rules, and `chart_svg.py` draws them:

- cocuyo is blue, and each other resolver is gray, with its name beside its bar or at its line's
  end. Five hues on one plot fail a check of every pair, which `chart_svg.py` names.
- A bar is the median of the rounds, and its whisker their range. A whisker shorter than its caps,
  8 px, is not drawn.
- A bar chart gives each resolver's value over cocuyo's within each round, as the median and the
  range of those ratios.
- A line chart draws a small dot for each round, and a ring at the median.
- A round reaches a rate when its client answered 95% of it. A rate is reached when more than
  half of the rounds reached it, and its p99 is the median of those rounds' p99.
- A resolver's latency line ends at the first rate it did not reach, which a cross marks.
- The latency chart stops below the lowest rate the floor reached and did not hold, because there
  its p99 measures the machine. With fewer than two rates below it, the chart says why it is not
  drawn.
- `summary.md` names each row of a resolver in which the responder used more than 70% of its
  core.

`chart.py publish` writes the charts to the branch `charts`, and only `bench.yml` runs it.

## Where the numbers go

`.github/workflows/bench.yml` runs the comparison on GitHub's `ubuntu-24.04-arm` runner on each
`v*` tag. The README shows the charts from the branch `charts`. A number from any other machine is
never published, and a number from macOS orders nothing.
