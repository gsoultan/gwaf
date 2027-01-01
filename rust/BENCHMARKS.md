# Rust port: the Go baseline

The numbers the Rust engine has to beat, taken before any Rust was written.
They also test the reason for porting, because an optimization aimed at a cost
that is not there is wasted work.

Measured 2027-01-01 on an Intel Xeon at 2.30 GHz, Linux 6.18, Go 1.27.5. The
process under test was pinned to 2 cores. The VM is shared hardware, so compare
Go and Rust only when both ran on the same machine in the same session.

## What the baseline says

1. **The garbage collector is not what limits gwaf or Gateon.** With collection
   switched off, gwaf's p99.9 does not move, and neither does Gateon's at
   light load. At saturation Gateon's p99 improves by about 15%.
2. **gwaf is about 11% of Gateon's CPU on a benign request.** If it cost
   nothing at all, Gateon would serve about 1.13 times the traffic.
3. **gwaf's own time is scanning and transforming, not regular expressions.**
   On a 1 KiB JSON body the prefilter is 39% and the transform stages 30%.
   No regular expression appears in the profile.

So the speed target for the Rust engine rests on a faster prefilter and fewer
passes over the same bytes. Removing the GC or replacing the regex engine will
not reach it.

## gwaf (commit f06e5de)

`GOMAXPROCS=2 taskset -c 0,1 make bench-publish`, 200,000 samples per workload.

| Workload | p50 | p90 | p99 | p99.9 | max |
|---|---|---|---|---|---|
| Benign GET, no body | 1.85 µs | 1.90 µs | 2.36 µs | 17.2 µs | 79.9 µs |
| Benign GET with query arguments | 6.99 µs | 7.19 µs | 19.9 µs | 30.5 µs | 468 µs |
| Benign POST, 1 KiB JSON | 29.4 µs | 30.6 µs | 48.7 µs | 66.4 µs | 185 µs |
| Blocked SQL injection | 1.26 µs | 1.38 µs | 1.78 µs | 15.8 µs | 129 µs |

Two rows miss the strict p50 targets on this CPU (query arguments 4 µs, JSON
20 µs), so `TestLatencyDistribution` fails here in strict mode. Those targets
are set for the reference machine in `docs/BENCHMARKS.md`, which is faster.

| Benchmark (median of 5) | Time | Allocations |
|---|---|---|
| BenignGET | 1.65 µs | 0 |
| BenignPOSTJSON | 30.8 µs | 0 |
| BenignLargeBody, 1 MiB | 30.4 ms (34.5 MB/s) | 6, 2.3 MB |
| ResponseText | 1.04 ms (250 MB/s) | 5, 533 KB |
| Attack | 1.77 µs | 4, 64 B |
| ManyArgs | 153 µs | 0 |
| RulesetScaling, 10 to 10,000 rules | 428 to 431 ns | 0 |
| Concurrent, 2 cores | 597 ns | 0 |

Detection is 349 of 349 and false positives are 0 of 182 on the evasion and
benign tests. `gwaf calibrate` finds every rule within its tier on 10,473
benign requests.

The same latency test with the collector on and off:

| Workload | p99.9, GC on | p99.9, GC off |
|---|---|---|
| Benign GET, no body | 18.6 µs | 18.3 µs |
| Benign GET with query arguments | 35.3 µs | 28.5 µs |
| Benign POST, 1 KiB JSON | 76.9 µs | 75.7 µs |
| Blocked SQL injection | 16.9 µs | 16.7 µs |

The query row sits inside run-to-run noise: the GC-on run in the first table
gave 30.5 µs. The maxima do fall, by up to six times on the JSON row, but each
is one sample in 200,000.

## Gateon (commit 5bdff72, gwaf v0.7.0)

Built without eBPF, `standard` profile, 2 GiB memory cgroup, pinned to cores 0
and 1. Load generator and backend ran on cores 2 and 3. Requests are `GET` over
TLS through the WAF to a local backend, with access logging on. "Legit" is one
separate client opening a new connection five times a second.

| Run | Requests/s | p50 | p99 | p99.9 | Legit p50 | Peak RSS | GC share of CPU |
|---|---|---|---|---|---|---|---|
| Idle | | | | | | 155 MiB | |
| 4 clients | 13,067 | 0.27 ms | 1.16 ms | 3.27 ms | 2.6 ms | 182 MiB | 2.1% |
| 64 clients, saturated | 20,403 | 2.76 ms | 9.80 ms | 16.2 ms | 6.0 ms | 197 MiB | 2.8% |
| Flood, 60 addresses, 256 clients | 18,719 | 12.4 ms | 30.8 ms | 47.9 ms | 21.8 ms | 240 MiB | 3.2% |
| 1 MB JSON bodies, 128 clients | 136 | 915 ms | 1.19 s | 1.36 s | 191 ms | **1,428 MiB** | 1.0% |
| HTTP/2 rapid reset, 128 connections | 15.5 M streams in 16 s | | | | 4.3 ms (max 2.7 s) | **1,402 MiB** | 3.5% |
| Slowloris, 6,000 workers, 60 addresses | | | | | 3.8 ms | 268 MiB | 0.8% |
| Bare TCP flood, 12,000 workers | 846k connects | | | | 42.5 ms (max 1.1 s) | 268 MiB | 0.8% |

No run was OOM-killed or panicked, and no legitimate request failed. Idle CPU
is 0%.

Collector on against nearly off (`GATEON_GOGC=-1`, one collection per run), two
runs each, alternated:

| Load | GC | Requests/s | p99 | p99.9 |
|---|---|---|---|---|
| 4 clients | on | 12,497 / 12,798 | 1.40 / 1.36 ms | 3.52 / 3.50 ms |
| 4 clients | off | 12,714 / 12,506 | 1.35 / 1.40 ms | 3.61 / 3.81 ms |
| 64 clients | on | 19,795 / 19,714 | 10.4 / 10.2 ms | 22.0 / 16.3 ms |
| 64 clients | off | 19,656 / 20,186 | 8.9 / 8.7 ms | 17.4 / 16.8 ms |

Where a saturated core goes: system calls 17%, gwaf about 11%, TLS writes 8%,
the path-statistics worker 8%, allocation 5%, GC 3%. These overlap and do not
add up to 100.

Memory after load is 208 MB: 107 MB is the executable's own pages, which the
kernel can drop, and 101 MB is anonymous. The live heap is 37 MB. About 44 MB
(21% of the total) is heap space the collector keeps beyond live data, and that
is the part a language without a GC saves for certain. The binary is 115.5 MB.

## What this does not show

- Real hardware with 2 cores. This was a 4-core VM with the process pinned.
- HTTP/3, WebSocket or gRPC traffic, or a Postgres database.
- Behaviour over hours. Each run lasted 8 to 30 seconds.

## R1: transforms and prefilter, Rust against Go

2027-01-01, same kind of machine as above, 2 pinned cores (one is used). Both
sides run every request-header group over the 10,153 distinct values of the
benign corpus (747,094 bytes) with the core ruleset: apply the chain, scan for
literals, collect candidate rules. Three runs each, alternated. Repeat with
`make rust-bench`.

| Engine | Time per value | Throughput | Allocations |
|---|---|---|---|
| Go | 2,041 to 2,043 ns | 36 MB/s | 0 |
| Rust | 658 to 662 ns | 111 to 112 MB/s | 0 |

Rust is 3.1 times as fast at this stage. A direct port was 1.7 times as fast
(1,193 ns). Most of the rest came from scanning each distinct form of a value
once instead of once per group, which the Go engine could also do, so the whole
factor is not the language's.

This covers the work R0 measured as 69% of a request (prefilter 39%, transforms
30%). It is not a whole-request figure: rule evaluation, bodies and the semantic
detectors are not ported yet.

## R5: whole requests, Rust against Go

2027-01-01, same kind of machine, 2 pinned cores, core ruleset. Three runs each,
alternated; the middle one is shown. Repeat with `make rust-bench`. The requests
are those of `TestLatencyDistribution`, 200,000 samples each.

| Workload | Go p50 | Rust p50 | Go p99 | Rust p99 | Go p99.9 | Rust p99.9 |
|---|---|---|---|---|---|---|
| Benign GET, no body | 1.87 µs | 1.02 µs | 2.57 µs | 1.33 µs | 19.5 µs | 14.8 µs |
| Benign GET with query arguments | 6.94 µs | 4.05 µs | 20.3 µs | 5.84 µs | 32.6 µs | 21.8 µs |
| Benign POST, 1 KiB JSON | 29.7 µs | 16.3 µs | 50.8 µs | 32.7 µs | 80.8 µs | 39.8 µs |
| Blocked SQL injection | 1.28 µs | 0.85 µs | 2.16 µs | 0.96 µs | 18.7 µs | 13.3 µs |

Rust meets the strict p50 target for JSON (20 µs), which Go misses on this CPU.
Both miss the one for query arguments (4 µs), Rust by 1%.

| Benchmark | Go | Rust |
|---|---|---|
| BenignLargeBody, 1 MiB | 31.5 ms | 13.9 ms |
| ResponseText, 256 KiB | 1.02 ms | 0.53 ms |
| Attack | 1.85 µs | 1.08 µs |
| ManyArgs, 200 arguments | 160 µs | 54.6 µs |
| RulesetScaling, 10 to 10,000 rules | 428 to 437 ns | 448 to 470 ns |

The last row is a request with nothing to inspect, and there Rust is about 5%
slower. What it shows is that neither grows with the ruleset.

### Over HTTP

Requests per second on 2 cores, 64 keep-alive connections, with seven ordinary
browser headers. The load generator, and for the proxies the backend, ran on the
other two cores. The generator is a scratch tool and not in this repository, so
take these as indicative.

| Server | Request | Go | Rust |
|---|---|---|---|
| `net/http` middleware, `gwaf-http` | GET with query | 36,066 (p99 6.2 ms) | 99,709 (p99 1.3 ms) |
| | POST, 0.9 KB JSON | 22,403 (8.9 ms) | 53,995 (2.1 ms) |
| | SQL injection, refused | 96,144 (3.3 ms) | 226,982 (3.3 ms) |
| `gwaf-proxy` | GET with query | 9,531 (17.7 ms) | 51,697 (2.1 ms) |
| | POST, 0.9 KB JSON | 7,990 (20.8 ms) | 33,772 (3.0 ms) |
| | SQL injection, refused | 71,164 (3.9 ms) | 159,010 (3.8 ms) |

Memory was 17 to 23 MB for the Go processes and 9 to 17 MB for the Rust ones.
With 512 connections the Go proxy took 103 MB and the Rust one 76 MB.
