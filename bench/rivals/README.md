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

`bench-rivals-responder` answers each query with one A record. `zig build bench-rivals
-Dcares=<prefix>` builds it and the Zig client. The Zig client links c-ares and glibc, and no
module of cocuyo's library or engine links either.

Each client takes the same arguments and prints one line of JSON:

```sh
<client> <port> <period_ns> <in_flight> <total> <warm_up>
```

- A period of 0 keeps `in_flight` lookups out at each instant. Any other period makes lookup `i`
  due at `i × period_ns`, with at most `in_flight` out.
- The line gives the lookups, the time, the failures, p50, p99, p99.9 and the maximum latency,
  the CPU time of the process, its peak resident memory, and the library's version.

## Run it

1. Run `python3 bench/rivals/run.py --test` and `python3 bench/rivals/chart.py --test`.
2. Run `python3 bench/rivals/run.py [--rounds <n>] [--port <port>] [--stacks <a,b>] rivals.json`.
3. Run `python3 bench/rivals/chart.py draw rivals.json charts`.

`run.py` needs Zig, Go, cargo and c-ares, named by `--cares` or `CARES_PREFIX`. glibc's client runs
only on Linux with `--port 53`, because `resolv.conf` names no port. It runs through `sudo -n
unshare --mount`, in a namespace whose `resolv.conf` names the responder.

`chart.py draw` writes four SVGs, their values in `rivals.json`, and a table in `summary.md`.
`chart.py publish` writes them to the branch `charts`, and only `bench.yml` runs it.

## Where the numbers go

`.github/workflows/bench.yml` runs the comparison on GitHub's `ubuntu-24.04-arm` runner on each
`v*` tag. The README shows the charts from the branch `charts`. A number from any other machine is
never published, and a number from macOS orders nothing.
