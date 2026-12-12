cocuyo 0.10.0 at 1da6f094, c-ares 1.34.8, glibc 2.39, Go 1.27.4, hickory-resolver 0.26.4.

| Resolver | Lookups a second, 128 in flight | CPU a lookup, 20,000/s | Peak memory, 20,000 names | Highest rate held |
| --- | --- | --- | --- | --- |
| cocuyo | 148,362 | 30 µs | 4.5 MiB | 20,000 |
| c-ares | 31,354 | 49 µs | 25.8 MiB | 5,000 |
| glibc getaddrinfo | 30,515 | 40 µs | 3.1 MiB | 10,000 |
| Go net | 18,467 | 52 µs | 8.9 MiB | 10,000 |
| hickory-resolver | 21,514 | 52 µs | 12.2 MiB | 5,000 |
| UDP, no resolver | 236,746 | 23 µs | 2.2 MiB | 20,000 |

Each value is the median of the rounds. The responder used at most 87% of its core in any row. With no resolver, the p99 was over 1 ms at 40,000 lookups a second. That p99 measures the machine, so the latency chart stops below that rate.

10 rounds, run 48976341091 of bench.yml, Neoverse-N2, 4 cores, Linux 7.0.0, 2026-12-12.
