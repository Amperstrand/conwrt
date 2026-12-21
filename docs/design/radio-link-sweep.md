# Design Note: Radio Link Sweep and Optimiser — choose a channel and width from evidence

Status: proposal (draft, 2026-12-21). Nothing described here is implemented yet.
Scope: a new `conwrt link-sweep` command family plus one new capability trait.
Evidence: a hand-run sweep of a 6 GHz WDS backhaul on 2026-12-20/21 — 89 measured
points, 57 channel/width hops, a 5 h night soak, one applied change and its 6 h
daytime soak (24 points, both nodes sampled at 1 Hz) — in the private bench repo,
`data/bench/gangap-ext-20261220/`. The species-level facts it produced are in
`docs/REPEATER-BACKHAUL.md`, `models/zyxel-ex5700-telenor.json` and #1287; the
tooling lessons are in the private bench repo's issue tracker.

## The insight

"Which channel and width should this WiFi link use?" is answered today by ACS
(a scan's view of busy time) or by hand. What a user feels is not the scan. It
is the link under real traffic: frames that are never acknowledged,
retransmissions, latency at idle and — more important — latency while the link is
saturated, and throughput.

Those can be measured the same way on any WiFi link, whatever the driver and the
topology, because the knobs are the same three (band, primary channel, width) and
the AP side is authoritative for all of them. So the measurement half has no
policy in it and can be generic. The *choice* between candidates is policy: one
household wants a link that never stutters, another wants the last megabit.

The design therefore splits the tool in two: a generic **measure** half (facts,
identical for everyone) and a pluggable **decide** half (goal profiles:
reliability, latency, throughput, balanced).

## What the hand-run sweep taught, and what each lesson requires

| # | What happened | Requirement on the tool |
| --- | --- | --- |
| 1 | `channel auto` + HE160 left the hostapd interface DISABLED; an explicit primary came up at 160 MHz. The wrong cause ("the DBDC chip refuses 160 MHz") was on record for a day. | Capabilities are probed at runtime, never assumed from a model file. "Refused" is a first-class result with the interface status captured. `apply` emulates the boot path before committing. |
| 2 | `wifi reload <radio>` reloaded every radio on mt76; `wifi up <radio>` was the scoped form. | Verify what a restart really restarts before relying on it. |
| 3 | A station-side channel switch (CSA) is unsupported there, so every hop is a re-association (3–13 s). The outcome depended on the restart path: after `wifi up <radio>` the STA transmitted at 80 MHz, after a full `wifi reload` at 160 MHz both ways (+33 % uplink). | Reconnect time is a measured cost. The sweep path and the apply path are not the same measurement. |
| 4 | Station counters reset at re-association; the 4-address peer's counters sit on the AP VLAN interface, not the AP interface. | Deltas are read inside one association. Where the per-peer counters live is a capability. |
| 5 | Two units of the same model family ran different BusyBox builds: an awk `\t` regex worked on one and not the other; `timeout`, `stat`, `paste`, `fold`, `curl` were absent. | Device-side helpers are BusyBox `sh` with a feature test. Nothing is assumed present. |
| 6 | A watchdog left its stop marker behind, so the next one stopped at once. An unattended staged sweep needed three independent safety layers (lease watchdog on the unit, guard timer on the host, stop marker). | Unattended operation is part of the design: heartbeats, guards, self-banking of results. |
| 7 | One soak point was 50 % down. It was a LAN client of the far node using the link, not the channel. | Contaminated points are flagged, never scored. |
| 8 | One receive chain of the far node's 6 GHz radio is deaf (−101 against −78/−80 dBm), so the link runs one stream in one direction. The average signal hid it. | Per-chain signal is captured; a hardware defect is reported as a finding, not tuned around. |
| 9 | A measurement that bypasses the link (another route, another radio) looks perfect. | A positive control per point: the peer's counters must move by at least the bytes sent. |
| 10 | A change on one radio can take a sibling on the same chip down. It did not — but that was the fear behind lesson 1. | After every hop the tuner's other radios are checked (status, station count) and a loss rolls the hop back. |
| 11 | 57 hops took 6.5 h with 60 s points; saying anything about reliability took a 5 h soak. | The time budget is an input (quick and full plans; soak only for the top candidates). |
| 12 | The applied change measured 266–317 Mbit/s up in its first, quiet hour. Over a 6 h soak by day its uplink median equalled the old setting's night soak (223 against 223) and only the downlink median moved (320 against 224). | Soaks are compared by median and spread over stated hours, never by the first points. Soaks of incumbent and candidate cover the same hours, or the comparison is reported as "across times of day". |
| 13 | 9 of 24 soak points carried an uplink burst (428–504 retransmitted segments in four) where the old setting's soak had 0 of 21. A visible suspect — the tuner's 2.4 GHz radio, which shares a dual-band chip with the 6 GHz one — was tested with 1 Hz samplers on both nodes: at none of the covered burst points was that radio above the clean points' traffic. The bursts sat in the points with the generally higher loss. Time of day stayed unexcluded. | A burst is an event with its own count next to the totals. Both nodes can be sampled at 1 Hz during a soak to answer "was it the other radio?". The report names only causes the counters showed and lists what remains unexcluded. |
| 14 | Channel time from `iw survey dump`, read once a second, did not accumulate: the "active" deltas went negative. Only a delta between two reads seconds apart meant something. | Every counter declares the read interval it is valid at. A sampler reading faster than that reports the counter as unusable, not as a number. |
| 15 | During the soak the surroundings of the link changed: the tuner's 5 GHz AP carried 0.5 Mbit/s on average in one hour and 7 in another, its stations went from 2 in the morning to 5 in the afternoon (other test clients), and the downlink sat lower from early afternoon on. Cause not determined. | Station counts and traffic on both nodes' client radios are captured with every point, so a change around the link is visible next to the numbers and a coinciding dip is reported as coincidence, not as a property of the channel. |
| 16 | The unattended bank script truncated the session log it was meant to append to: a "start fresh" redirect meant for the dry-run file ran on the real path. The dry run had passed, because it redirected that path elsewhere. Found by reading the log back; repaired from git. | A write is not done until it is read back (length, headings). A dry run writes the same kind of file as the real run — a copy — never a differently-shaped path. |
| 17 | Stopping a transient `systemd-run --on-active` timer removed its never-started service unit as well; the by-hand `systemctl start` then had nothing to start. | The bank and guard jobs are plain scripts that can be run by hand. A transient unit is a scheduling detail, and the record says which one ran. |

## Scope

In:

- OpenWrt nodes reached over SSH, on any WiFi driver (mt76, ath9k/10k/11k, rtw89,
  Broadcom's brcm*): the tool uses `iw`, `ubus`, `/sys` and `uci`, not driver
  paths.
- Links where we control the AP side of the radio to tune: a 4-address (WDS)
  backhaul, an 802.11s mesh on one radio, an AP's client-serving radio, and —
  measure-only — a node in STA mode comparing the APs it can see.
- Goals: reliability, latency, throughput, balanced (section 5).

Out, for now: TX power and per-client rate control, band steering, SQM, and
changing an AP we do not administer (it can still be the far end of a
measure-only run).

## Concepts

| Term | Meaning |
| --- | --- |
| tuner | the node whose radio is changed. Always the AP side: channel and width are AP-authoritative, which is why the far node needs no change during a sweep. |
| link | one radio of the tuner plus the peer(s) on it: band, SSID, the interface names on both ends. |
| far node | the other end of the link. It runs the probes (it is where traffic originates and where the link is *felt*). |
| reflector | the traffic sink/source the far node talks to: an iperf3 server on the tuner or on a host behind it. |
| candidate | `(band, primary channel, width)`, or `auto` (what the unit does today — always measured, as the baseline). |
| point | one measurement at a candidate (section 3). |
| run | a sweep over a plan of candidates; optionally a soak for the top candidates. |

## Pipeline

### 1. `capabilities` — probe both nodes, believe the unit

Every probe answers a question the sweep had to answer by hand. Results are one
`capabilities.json` per node and are keyed by the firmware build (same build,
same answers).

| Probe | How | Answers |
| --- | --- | --- |
| radios and bands | `iw dev`, `iw phy` | interface names, bands, the channel list including disabled (regulatory, radar) channels, the widths per band, 160 MHz support, 6 GHz PSC channels |
| restart semantics | restart one radio, compare the other radios' interface age and counters | is `wifi up <radio>` really scoped; does `wifi reload <radio>` honour its argument |
| channel switch | `iw dev <if> set channel` on a throwaway interface, or a known-quirks table | CSA supported, or "every change is a restart" |
| status sources | `ubus call hostapd.<if> get_status`, `iw dev <if> station dump` on each candidate interface | which interface carries each peer's counters (a 4-address peer sits on the AP VLAN interface) |
| BusyBox dialect | feature tests | which awk, `timeout`, `seq`, `jsonfilter`; `iperf3` present on both ends (else offer the offline install, or degrade to a BusyBox-only throughput test) |
| environment | `/sys/class/thermal`, `iw dev <if> survey dump` | thermal zones to watch, DFS channels and their CAC cost, current busy time |
| known quirks | `models/*.json` as a hint, confirmed by the probes above | for example "ACS + 160 MHz is refused" |

A model file may skip a probe; it never replaces one. Hardware variants of one
model differ, and the unit is the authority.

### 2. `plan` — candidates in the order of least disruption

- For each band in scope: the widths the radio supports × the primaries the
  channel list allows. `--quick` takes the 6 GHz PSC primaries (every 4th
  channel) with 80 and 160 MHz; `--full` takes every primary at every width.
- `auto` is always the first candidate: it is the incumbent, measured in the
  same conditions as the challengers.
- DFS channels are allowed but flagged, with the CAC time added to the hop
  timeout.
- The plan prints its cost before anything runs (candidates × point time +
  hops × reconnect time), and `--max-minutes` truncates it. The hand-run sweep:
  16 candidates at 60 s plus hops ≈ 25 min; 57 candidates took 6.5 h.

### 3. `run` — the point protocol

One point is the unit of evidence. It is the same for every link kind; only
where it runs differs (always on the far node, against the reflector).

| Step | What | Default |
| --- | --- | --- |
| hop | stage channel and width on the tuner (`uci set`, never a commit), scoped restart, wait for the far node to associate | timeout 100 s; record the time or the failure |
| settle | nothing | 5 s |
| link facts | both ends: frequency, width, centre frequency, signal average and per chain, tx/rx bitrate with stream count, interface status | — |
| idle latency | pings with no other traffic | 20 × 200 ms → min/avg/max |
| TCP down | `iperf3` with a concurrent ping stream | 10 s → loaded RTT min/avg/p50/p95/p99/max, bytes, retransmits |
| TCP up | the same, other direction | 10 s |
| UDP | a fixed offered rate, both ways | 60 Mbit/s, 6 s → loss %, jitter |
| counters | per peer, both ends, read before and after inside the same association | never-acked share per direction, busy time delta, temperatures |
| contamination | bytes seen on the link against bytes sent by the test | flagged if foreign traffic was more than 10 % of the load |
| positive control | did the peer's counters move by at least the bytes sent | else the point is `link-bypassed`, not a measurement |
| collateral | the tuner's other radios: status and station count, compared with before the hop | a lost sibling rolls the hop back |

Recorded per point: the raw captures and one row of a versioned CSV (section
"Results format"). `rc` is non-zero for a failed point and says which step
failed; a failed point is data ("this candidate did not come up"), not an abort.
The run aborts only when the far node does not come back after a revert.

### 4. `soak` — reliability is a property of time

One 60 s point cannot tell a stable channel from a lucky minute. For the top
`k` candidates (default: the incumbent and the best challenger, `k = 2`):

- a point every 15 min (shorter tests: 6 s each way);
- passive between points: association changes (a flap is an event), never-acked
  share at idle every 5 min, temperatures, station counts on both nodes' client
  radios;
- 1 Hz samplers on both nodes (interface bytes, per-peer frames never
  acknowledged), so that a loss burst can be read against traffic on the other
  radios (lesson 13); a counter that does not accumulate at that rate is recorded
  as unusable (lesson 14);
- the summary carries events per hour next to the throughput and latency
  statistics, the points with a retransmission burst, and the lowest point with
  its cause when known.

Soaks run unattended (section "Safety envelope", rule 7). Default 60 min for
`run --soak`; hours are an explicit `--soak-minutes`. The incumbent and the
candidate are soaked over the same hours of the day, interleaved when the budget
allows. Soaks taken at different times are still shown, side by side, labelled
"across times of day" — the applied change of the hand-run run gained a clear
downlink and an equal uplink median that way, with more uplink bursts than the
night soak of the old setting, and no way to tell whether the setting or the
hour made the difference (lesson 12).

### 5. `analyze` — gates first, then the goal

Per candidate, over its points and its soak:

| Metric | Definition | Scale |
| --- | --- | --- |
| `flaps` | associations lost during the candidate's windows | absolute |
| `assoc_fail` | hops where the far node did not associate in time | absolute |
| `unacked` | frames never acknowledged, worst direction, % of frames sent | hardware-dependent: compared with the incumbent |
| `retrans` | TCP retransmissions per GB sent, worst direction | absolute |
| `bursts` | soak points with more than 20 retransmitted segments in one direction (a starting value, per 10 s test) | absolute, reported next to `retrans` |
| `udp_loss` | worst direction, % | absolute |
| `rtt_idle` | median of the idle averages, ms | absolute |
| `rtt_load_p95` | loaded p95, worst direction, ms | absolute |
| `rtt_load_max` | loaded maximum, worst direction, ms | reported, lightly weighted (one spike is one sample) |
| `tput` | harmonic mean of TCP down and up, each the median over the candidate's points, Mbit/s — an asymmetric link is penalised, and a quiet first hour does not stand for the soak (lesson 12) | absolute |

**Gates make a candidate eligible.** Starting values, all adjustable:
`flaps = 0`, `assoc_fail = 0`, `udp_loss ≤ 1 %`, `unacked ≤ 1.5 × incumbent`,
`rtt_load_p95 ≤ 200 ms`, fewer than half the points contaminated. A candidate
that fails a gate is shown in the table with the reason and is never
recommended, whatever its throughput.

**The goal orders the eligible candidates.**

| Goal | Primary sort | Secondary | Floor on the other axes |
| --- | --- | --- | --- |
| `reliability` | `unacked`, `retrans`, `udp_loss` (in that order, each within 10 % of the best counts as a tie) | `rtt_load_p95` | `tput ≥ 0.9 × incumbent` |
| `latency` | `rtt_load_p95` | `rtt_idle`, `unacked` | `tput ≥ 0.9 × incumbent` |
| `throughput` | `tput` | `unacked` | the gates only |
| `balanced` | `0.40 · reliability + 0.30 · latency + 0.30 · throughput`, each term normalised to 0–1 across the eligible candidates | — | the gates only |

`reliability` and `latency` treat throughput as something to be *good enough*,
not maximal — the preference most people state and almost no tool offers.

**Hysteresis.** A challenger is recommended only if it beats the incumbent on
the goal's primary metric by a margin (default 10 %) *and* the evidence is
enough (at least three points, or a soak). Otherwise the answer is "keep
`auto`/the incumbent". A change costs a re-association and carries the
unproven-boot risk of section 6; it has to be worth that.

**Confidence** is reported with the recommendation: low (one or two points),
medium (three or more points), high (a soak without an event). A recommendation
never appears without its confidence and a one-sentence trade-off ("47 % more
downstream, loaded p99 2.4× the incumbent's").

### 6. `apply` — a separate verb with its own gates

A sweep never commits. Applying is a different operation because it is the one
that has to survive a reboot:

1. Identify the tuner (MAC or serial must match) and count the doors: a
   management path that does not depend on the link must exist and be proven
   this run.
2. Emulate the boot path: stage the candidate, then restart **all** of the
   tuner's radios together (the full reload). Check the candidate's interface,
   the far node's association, and every sibling radio.
3. Measure one point on the emulated state — it is the number that will count,
   and it differs from the sweep's (`wifi up <radio>`) number.
4. Commit, read the values back, and diff the config file: only the intended
   lines may differ.
5. Soak the applied state with an automatic revert (rule 7).
6. Prompt for the reboot test with its cost in seconds and affected clients.
   It runs only with `--reboot-test`.

The output of step 4 is also the desired state: `apply` prints the
`profile.v1` change (`channel`, `htmode` on the radio) so that the result goes
through the normal `profile check` / `profile apply` path and the unit does not
drift from its declaration. To stop that drift from being created silently,
profiles gain a static rule: `htmode = "HE160"` requires an explicit 160-capable
primary unless the model says the driver accepts ACS with 160 MHz, and a 6 GHz
radio requires SAE or OWE. The 2026-12-20 refusal would have been caught at
`profile check`.

### 7. `report`

A Markdown report plus machine-readable files:

- a table per candidate (the metrics above, the confidence, the trade-off);
- a channel × width map per band (the "map out the frequencies" view);
- the recommendation with its goal and the hysteresis decision;
- findings that are not about the channel: a deaf chain, a never-acked share
  that is high in every candidate, a sibling radio that blipped, a DFS cost.

## Safety envelope

These are gates in the code, not advice in a document. Each one exists because
its absence cost something, here or in the repo's incident record.

1. **Identify before the first write.** Every node's MAC or serial must match
   what the operator named. On a bench of identical units "the AP" is ambiguous.
2. **Count the doors.** The tuner needs a management path that does not cross
   the link being tuned, proven in this run. The far node is never changed by
   `run`; if a plan must change it, a snapshot and a revert timer run on that
   unit first.
3. **A sweep stages only.** No commit, inside an on-unit lease watchdog that
   reverts when the orchestrator stops renewing, plus a guard timer on the host
   for the case the orchestrator is gone. Stop markers are cleared before every
   start.
4. **The restart is the verified one.** A full reload needs
   `--allow-full-reload`. Generated scripts never contain a bare `wifi` (the
   existing guard stays).
5. **Nothing else is touched.** Not other radios, not keys, no reboot during a
   run or a soak. A reboot is `apply --reboot-test`, by name.
6. **A failed hop reverts; a far node that does not come back stops the run.**
   The revert to the incumbent is always the first thing a hop knows how to do.
7. **Unattended runs survive their session** (transient units, a pid file per
   process, only own pids killed after a command-line check), log heartbeats —
   never errors only — state their automatic revert rules before starting, and
   bank their results without a human.
8. **A negative needs a positive control.** Zero loss is a fact only after the
   link was proven to carry the test.
9. **Cross traffic is flagged, not scored.**

## Where the code lives

Following the layering the repository already enforces (ADR-0001, ADR-0003,
ADR-0006, ADR-0008):

- **Pure logic, a Tier-A crate** (`no_std` + alloc): the `iw phy` parser that
  yields the plan; the parsers for `iperf3` JSON, ping statistics, `iw station
  dump` and `survey dump`; the gate and goal scoring; the Markdown and JSON
  rendering; the results schema. Unit-tested on fixtures recorded from real
  units (the sweep's raw captures, redacted).
- **Device I/O, the provider** (`providers/conwrt-local-std`): one new
  capability trait, `WirelessControl` — `radios()`, `stage(radio, channel,
  width)`, `revert()`, `restart(radio, Scoped | Full)`, `peers(radio)`,
  `lease_start / renew / stop`. The BusyBox helpers are generated shell,
  uploaded and md5-verified, as the hand-run harness did.
- **The executor's deadman** arms today for plans that restart networking. A
  wireless-only change on a node that is *managed over that link* severs the
  channel just the same: `plan_restarts_network` grows a second class, or the
  lease watchdog of this design covers it. Either way a repeater managed over
  its own backhaul must never be left without an automatic revert.
- **CLI**: `conwrt link-sweep capabilities | plan | run | analyze | apply |
  report`, one module under `apps/conwrt-cli/src/`, following the existing
  subcommand modules. It reads a small link description (tuner, far node,
  reflector, band, SSID name — no key is ever read: staging a channel does not
  need it).
- **Models**: quirks as hints. A structured block for radio facts (the model
  files already carry prose) is optional and never load-bearing.

## Results format (v1)

`points.csv`, one row per point — a trimmed version of the schema the hand-run
sweep settled on after 89 points:

```
idx, phase, utc, band, primary, width_mhz, reconnect_s, assoc_ok,
freq_mhz, center_mhz, signal_dbm, signal_chains, far_rx_bitrate, far_tx_bitrate,
tuner_tx_bitrate, tuner_rx_bitrate, noise_dbm, busy_pct,
idle_rtt_min, idle_rtt_avg, idle_rtt_max,
load_rtt_down_min, load_rtt_down_avg, load_rtt_down_p50, load_rtt_down_p95, load_rtt_down_p99, load_rtt_down_max,
load_rtt_up_min, load_rtt_up_avg, load_rtt_up_p50, load_rtt_up_p95, load_rtt_up_p99, load_rtt_up_max,
tcp_down_mb, tcp_down_sent_mb, tcp_down_retrans, tcp_up_mb, tcp_up_sent_mb, tcp_up_retrans,
udp_down_mb, udp_down_jitter_ms, udp_down_lost_pct, udp_up_mb, udp_up_jitter_ms, udp_up_lost_pct,
unacked_tuner_to_far_pct, unacked_far_to_tuner_pct,
tuner_other_stations, far_other_stations,
contaminated, link_verified, sibling_radios_ok, tuner_thermal, far_thermal, rc, notes
```

`tuner_other_stations` and `far_other_stations` are the station counts of the two
nodes' client radios outside the link, in a fixed order (`2g=1 5g=2`), captured
with the point (lesson 15). A soak adds `soak.csv` — one row per point with the
sampler-derived rates of the other radios over the test windows — and the raw
sampler logs beside it.

`recommendation.json`: the goal, the gates used, the eligible candidates with
their metrics and confidence, the incumbent, the chosen candidate or "keep",
the trade-off sentence, the findings, and the `profile.v1` change that `apply`
would make.

## Delivery in milestones

1. **M1 — decide on existing data.** The Tier-A parsers, gates, goals and
   report, run over a recorded `points.csv`; fixtures from the hand-run sweep.
   Nothing touches a device. This alone turns a night's raw CSV into a
   recommendation with a confidence, and it is where the goal definitions get
   argued about.
2. **M2 — capabilities and plan.** The probes and the candidate generator, with
   the BusyBox helpers; `link-sweep capabilities` and `link-sweep plan` on a
   live unit, read-only.
3. **M3 — run.** The point protocol, the lease watchdog, the guard, the
   collateral check; `run --dry` (measure the incumbent, change nothing) first.
4. **M4 — soak and apply.** Soak with automatic revert; `apply` with the boot
   emulation, the profile change and the read-back; the profile static rule.
5. **Later.** Measure-only mode for STA nodes; mesh links; a map image;
   multi-goal comparison in one report.

## Open questions

1. Default goal: `balanced`, or `reliability` because that is the stated
   preference of most people?
2. Gate and weight values in section 5 are starting points from one link.
   They need a second and third link before they are defaults.
3. Default soak length: 60 min in `run --soak`, or longer because the one
   dip of the hand-run soak came five hours in?
4. Should `run` ever change the far node (a STA node's band or AP choice), or
   stay AP-only until the lease watchdog has been exercised on more units?
5. Name: `link-sweep` (used here), `radio-map`, or `backhaul-tune`.
6. Rust-first for M1 (the scoring is small and the fixtures exist) or a Python
   prototype first — the repository's direction is Rust for the runtime core.
