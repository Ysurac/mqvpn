# mqvpn Benchmark Report (netns)

Asymmetric dual-path environment emulated with Linux network namespaces and tc netem. Sections 2.2 and 3.2 use a symmetric pair instead (2 × 100 Mbit / 25 ms).

| Path | Rate | Delay |
|------|:---:|:---:|
| Path A (primary) | 300 Mbit | 10ms |
| Path B (secondary) | 80 Mbit | 30ms |
| **Combined theoretical max** | **380 Mbps** | — |

Measured on 2026-12-12 with `main` at `f32bf2ae`. Build, machine and commands are under [Test Conditions](#test-conditions).

## 1. Failover — Zero Downtime on Either Path Failure

With the WLB scheduler and 4 TCP streams, throughput never drops to zero when either path fails: no 0.5 s interval of either run reads 0 Mbps. Traffic shifts to the surviving path within the first interval after the fault.

### Path A failure (primary, 300 Mbit)

![Path A Failover](failover_netns_pathA.png)

**0 downtime** — traffic shifts to Path B within 0.5 s of the fault at t=20s.

| Phase | Throughput (avg) | Detail |
|-------|:---:|--------|
| Pre-fault (t=0–20s) | 295 Mbps | Dual-path, both paths active |
| Degraded (t=20–40s) | 73 Mbps | Path B capacity only |
| Recovery (t=40–50s) | 265 Mbps | Path A re-added; back above 90% of the pre-fault average 2.5 s after the link returns |
| Post-recovery (t=50–75s) | 317 Mbps | Full dual-path restored |

### Path B failure (secondary, 80 Mbit)

![Path B Failover](failover_netns_pathB.png)

**0 downtime** — Path A carries most of the traffic, so losing Path B costs about 9%.

| Phase | Throughput (avg) | Detail |
|-------|:---:|--------|
| Pre-fault (t=0–20s) | 294 Mbps | Dual-path, both paths active |
| Degraded (t=20–40s) | 268 Mbps | Path A capacity only |
| Recovery (t=40–50s) | 306 Mbps | Path B re-added, flows spread over both paths again |
| Post-recovery (t=50–75s) | 308 Mbps | Full dual-path restored |

## 2. Bandwidth Aggregation — WLB vs MinRTT

How much more the tunnel carries over two paths than over one, by number of parallel TCP streams. For each stream count iperf3 sends TCP through the tunnel for 10 s, once with Path A only (single-path) and once with both paths (multipath), and this is done three times. The whole sweep runs once per scheduler. Hybrid mode is off.

The tables give the mean of the three runs, with the lowest and highest run in brackets. In the charts the bars are the means and the whiskers span the lowest to the highest run.

WLB pins each TCP flow to one path and shares the flows out across the paths by weight; a packet goes another way only while its flow's path cannot send. MinRTT prefers the lowest-latency path for every packet.

### 2.1 Asymmetric pair (300 Mbit / 10 ms + 80 Mbit / 30 ms)

![Bandwidth Aggregation Comparison, asymmetric pair](aggregate_compare_minrtt_vs_wlb_netns.png)

| Streams | Single-path (Mbps) | MinRTT (Mbps) | WLB (Mbps) | WLB vs MinRTT | WLB % of Max |
|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | 256 | 116 (91–128) | 40 (36–45) | -66% | 10% |
| 2 | 260 | 269 (267–273) | 179 (160–216) | -33% | 47% |
| 4 | 263 | 273 (263–279) | 282 (274–293) | +3% | 74% |
| 8 | 263 | 269 (260–282) | 324 (318–329) | +21% | 85% |
| 16 | 263 | 264 (264–265) | 325 (321–331) | +23% | 86% |
| 32 | 262 | 264 (264–265) | 323 (322–325) | +22% | 85% |
| 64 | 260 | 262 (262–263) | 316 (308–320) | +20% | 83% |

Single-path is Path A alone, as measured in the MinRTT run. The WLB run's single-path means differ by at most 1.1 Mbps.

- WLB peak: **325 Mbps** at 16 streams — 86% of theoretical max (380 Mbps)
- MinRTT peak: **273 Mbps** at 4 streams — 72% of theoretical max
- From 8 streams up, WLB carries 20–23% more than MinRTT. MinRTT stays near the single-path level (262–273 Mbps from 2 streams up, against 256–263 Mbps), so Path B adds little to it.
- At 4 streams the two are close: 282 against 273 Mbps, and their runs overlap.
- With one or two streams on this pair, WLB is below single-path: 40 Mbps with one stream, 179 Mbps with two (160–216). MinRTT with one stream reaches 116 Mbps (91–128). With hybrid mode a single stream uses both paths and reaches 349 Mbps on the same pair ([section 3](#hybrid-mode)).

Why one stream lands on the slower path: iperf3 opens a control connection before the data stream, so the tunnel carries two TCP flows. A path that has carried little traffic so far keeps a minimum weight, and at the start of a session that is enough for the first two flows to go one to each path: the control connection to Path A, the data stream to Path B (80 Mbit). The pin holds for the run.

### 2.2 Symmetric pair (2 × 100 Mbit / 25 ms)

![Bandwidth Aggregation Comparison, symmetric pair](aggregate_compare_minrtt_vs_wlb_netns_sym.png)

The same sweep on two equal paths. The theoretical max is 200 Mbps.

| Streams | Single-path (Mbps) | MinRTT (Mbps) | WLB (Mbps) | WLB vs MinRTT | WLB % of Max |
|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | 84 | 82 (48–100) | 75 (48–88) | -9% | 37% |
| 2 | 85 | 120 (118–124) | 169 (167–170) | +41% | 84% |
| 4 | 86 | 163 (156–173) | 164 (152–172) | +1% | 82% |
| 8 | 86 | 130 (106–172) | 172 (172–172) | +32% | 86% |
| 16 | 86 | 131 (109–172) | 166 (160–174) | +27% | 83% |
| 32 | 85 | 148 (138–165) | 172 (172–172) | +16% | 86% |
| 64 | 84 | 115 (105–126) | 163 (159–171) | +41% | 81% |

Single-path is Path A alone, as measured in the MinRTT run. The WLB run's single-path means differ by at most 0.9 Mbps.

- From 2 streams up, WLB carries 163–172 Mbps, 81–86% of the theoretical max, about twice the single-path rate (84–86 Mbps). Its runs stay within 152–174 Mbps.
- One WLB stream is pinned to one path. Two of the three runs reach the single-path rate (88 against 84 Mbps); one run reached 48 Mbps. With hybrid mode one stream reaches 183 Mbps ([section 3](#hybrid-mode)).
- MinRTT is uneven from run to run: at 8 and 16 streams single runs range from 106 to 172 Mbps. From 2 streams up its means are below WLB, at 4 streams by 1% only (163 against 164 Mbps). With one stream its runs range from 48 to 100 Mbps.

<a id="hybrid-mode"></a>
## 3. Hybrid Mode (TCP Boost) — One TCP Flow over Both Paths

Hybrid mode (TCP boost in the apps) carries TCP over its own lane, so even a single TCP connection uses every path. It is off unless the `[Hybrid]` section of the config enables it.

The sweep of section 2 is measured here in three arms: Path A only, both paths with hybrid mode off (the mode of section 2), and both paths with hybrid mode on. The scheduler is WLB. Each point is the mean of three runs, and the whiskers span the lowest to the highest run.

### 3.1 Asymmetric pair (300 Mbit / 10 ms + 80 Mbit / 30 ms)

![Hybrid mode, asymmetric pair](../bench_results/hybrid_mode/hybrid_mode_asym_wlb_1797075372.png)

| Streams | 1 | 2 | 4 | 8 | 16 | 32 | 64 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Single-path (Mbps) | 265 | 265 | 265 | 265 | 266 | 266 | 265 |
| Multipath, hybrid off (Mbps) | 61 | 218 | 299 | 323 | 328 | 330 | 331 |
| Multipath, hybrid on (Mbps) | **349** | 347 | 347 | 347 | 347 | 347 | 347 |

- With hybrid mode on, one stream reaches 349 Mbps, 92% of the theoretical max (380 Mbps). With hybrid mode off it reaches 61 Mbps, below Path A alone (265 Mbps).
- Hybrid mode on carries 347–349 Mbps at every stream count.
- Hybrid mode off passes the single path from 4 streams and levels off near 330 Mbps, 5–7% below hybrid mode on.

### 3.2 Symmetric pair (2 × 100 Mbit / 25 ms)

![Hybrid mode, symmetric pair](../bench_results/hybrid_mode/hybrid_mode_sym_wlb_1797073653.png)

| Streams | 1 | 2 | 4 | 8 | 16 | 32 | 64 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Single-path (Mbps) | 90 | 90 | 88 | 89 | 88 | 88 | 88 |
| Multipath, hybrid off (Mbps) | 90 | 165 | 176 | 175 | 171 | 164 | 167 |
| Multipath, hybrid on (Mbps) | **183** | 183 | 183 | 183 | 183 | 182 | 183 |

- With hybrid mode on, one stream reaches 183 Mbps, 92% of the theoretical max (200 Mbps). With hybrid mode off it reaches 90 Mbps, the single-path rate.
- Hybrid mode on carries 182–183 Mbps at every stream count. Hybrid mode off carries 164–176 Mbps from 2 streams up.
- In one of the 63 runs on this pair (hybrid mode off, one stream, second run) one path carried under 5% of the traffic, and the run reached 77 Mbps. It is counted in the mean.

The hybrid-off arm is the same mode as the WLB column of section 2, measured by another script with longer runs (15 s after 3 s left out, against 10 s). Compare figures within a section, not between the two.

## 4. UDP Rate Sweep — Loss & Jitter under Increasing Load

UDP benchmarks sweep send rate to find the saturation point and compare loss/jitter behavior across schedulers.

- **Bulk** (1100B payload): rate sweep 10–380 Mbps
- **VoIP** (160B payload): rate sweep 1–200 Mbps
- Duration: 15s per rate point

### 4.1 Bulk (1100B) — Saturation Point Shift

![1100B Loss](udp_sweep_netns_1100B_loss.png)
![1100B Jitter](udp_sweep_netns_1100B_jitter.png)

Multipath shifts the saturation point upward compared to single-path.

| Condition | Loss at 250 Mbps | Loss at 300 Mbps | Loss at 350 Mbps | Loss at 380 Mbps |
|-----------|:---:|:---:|:---:|:---:|
| Single-path | 0.51% | 11.52% | 24.16% | 30.19% |
| Multipath WLB | 0.03% | 0.03% | 2.87% | 10.96% |
| Multipath MinRTT | 0.03% | 0.00% | 18.85% | 28.78% |

Single-path starts to lose packets between 250 and 300 Mbps, where Path A fills. Both multipath schedulers carry 300 Mbps with under 0.1% loss. Above that, WLB loses far less than MinRTT: 2.9% against 18.9% at 350 Mbps.

**Jitter: WLB is far higher.** WLB jitter is 2–18 ms across the sweep, highest at the lowest rates (17.5 ms at 10 Mbps, 2–4 ms from 75 to 350 Mbps). MinRTT stays below 0.2 ms at every rate. WLB distributes packets across paths with different delays (10ms vs 30ms), and the resulting reordering shows up as jitter. MinRTT avoids this by keeping packets on the lowest-latency path while it has room.

### 4.2 VoIP (160B) — Small Packets

![160B Loss](udp_sweep_netns_160B_loss.png)
![160B Jitter](udp_sweep_netns_160B_jitter.png)

| Condition | Loss at 100 Mbps | Loss at 150 Mbps | Loss at 200 Mbps |
|-----------|:---:|:---:|:---:|
| Single-path | 0.09% | 0.36% | 10.97% |
| Multipath WLB | 0.05% | 0.09% | 1.31% |
| Multipath MinRTT | 0.00% | 0.00% | 0.91% |

Up to 150 Mbps all three stay under 0.4% loss. At 200 Mbps single-path loses 11.0%, while both multipath schedulers stay near 1%.

Small packets cost more per payload byte. The same payload rate means about 7 times as many packets as with 1100B payloads, and every packet carries the tunnel's headers:

| Payload | 100 Mbps = | Ratio |
|---------|:---:|:---:|
| 1100B (bulk) | ~11,000 pps | 1x |
| 160B (VoIP) | ~78,000 pps | 7x |

A 160B stream therefore fills Path A at a lower payload rate than a 1100B stream does: between 150 and 200 Mbps, against 250–300 Mbps. Adding the second path cuts the loss at 200 Mbps from 11.0% to about 1%, which points to link capacity, not per-packet processing, as the limit at that rate.

WLB jitter is higher here too: 14.6 ms at 1 Mbps, below 2 ms from 20 Mbps up. MinRTT stays below 0.2 ms.

### 4.3 Scheduler Trade-off Summary

| | WLB | MinRTT |
|---|---|---|
| **Strength** | Highest aggregate TCP throughput from 8 flows up on both pairs; less UDP loss past single-path capacity | Low UDP jitter (below 0.2 ms) |
| **Weakness** | UDP jitter of 0.3–18 ms (delay gap → reordering); on the asymmetric pair one or two TCP flows fall below single-path, unless hybrid mode is on ([section 3](#hybrid-mode)) | On the asymmetric pair, TCP is below single-path with one stream and near single-path from 2 streams up; uneven from run to run on the symmetric pair; high UDP loss above 300 Mbps |
| **Best for** | Bulk transfers, many parallel flows | VoIP, gaming, real-time streams |

WLB is built for aggregate TCP throughput — it distributes flows in proportion to path capacity. For UDP, the delay difference between the paths (10ms vs 30ms) reorders packets, which shows up as jitter. This is a design trade-off, not a bug: TCP absorbs reordering in its receive buffer, UDP does not.

**Recommendation:** Use MinRTT for latency-sensitive UDP workloads. Use WLB when maximizing aggregate throughput is the priority.

## Test Conditions

| Parameter | Value |
|-----------|-------|
| Environment | Linux network namespace (netns) |
| Path emulation | tc netem |
| Congestion control | BBR2+ |
| mqvpn | `main` at `f32bf2ae`, xquic `94eca5ae` |
| Build | `./build.sh` (Release), cc (Ubuntu 13.3.0) 13.3.0, no extra C flags |
| Date | 2026-12-12 |
| Machine | AMD Ryzen 9 5950X (32 threads), Linux 7.0.0-44-generic |
| Container | Ubuntu 24.04, privileged, iperf 3.16 |

Raw results are in [`bench_results/`](../bench_results/) (`failover_netns_20261212_*.json`, `udp_sweep_netns_20261212_110732.json`; aggregation: `aggregate_netns_20261212_142035.json` and `_143340.json` for the asymmetric pair, `_144720.json` and `_150100.json` for the symmetric pair), with the full environment record in [`bench_results/env_2026-12.txt`](../bench_results/env_2026-12.txt).

### Failover

```
iperf3 -c <tunnel_ip> -t 75 -P 4 --interval 0.5 --json
```

- Scheduler: WLB
- Fault injection at t=20s: `ip link set <path_if> down` on both ends of the path (client and server namespaces)
- Fault recovery at t=40s: `ip link set <path_if> up` on both ends, then the address and the netem rule are added again

### Aggregate

```
iperf3 -c <tunnel_ip> -t 10 -P <streams> --json
```

- Streams sweep: 1, 2, 4, 8, 16, 32, 64
- Each stream count measured three times (`REPEAT=3`, the script default), each time single-path (Path A only) and then multipath (Path A + B)
- Asymmetric pair (script default): `delay 10ms rate 300mbit` on Path A, `delay 30ms rate 80mbit` on Path B
- Symmetric pair: `NETEM_A="delay 25ms rate 100mbit limit 2000" NETEM_B="$NETEM_A"`, the pair of the symmetric hybrid run

### Hybrid

```
iperf3 -c <tunnel_ip> -t 15 -O 3 -P <streams> --json
```

- `benchmarks/bench_hybrid_scheduler.sh`, scheduler WLB, streams 1, 2, 4, 8, 16, 32, 64, three runs per point
- Three arms per point: single-path (Path A only), multipath with hybrid mode off, multipath with hybrid mode on
- Asymmetric pair: `NETEM="delay 10ms rate 300mbit limit 2000" NETEM_HI="delay 30ms rate 80mbit limit 2000"`
- Symmetric pair (script default): `delay 25ms rate 100mbit limit 2000` on both paths
- Results: `bench_results/hybrid_mode/hybrid_mode_1797075372.csv` (asymmetric), `hybrid_mode_1797073653.csv` (symmetric)

### UDP Sweep

```
iperf3 -u -c <tunnel_ip> -b <rate>M -l <pkt_size> -t 15 --json
```

- Packet sizes: 1100B (bulk), 160B (VoIP)
- 3 conditions: single-path (Path A), multipath WLB, multipath MinRTT
- TUN MTU: 1182 (1100B payload fits within tunnel capacity: 1100 + 28 = 1128 < 1182)
