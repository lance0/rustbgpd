# RIB pacing: measured waits and policy-move costs

> **Document class: HISTORICAL.** November and December 2026 lab measurements.

These measurements use different clocks. A wait observed on the wire includes work outside the RIB; a probe timed only to RIB application does not. None measures a release-wide latency bound.

The [source excerpts](artifacts/rib-pacing-waits-2026-12/README.md) retain the per-leg maxima, individual join clocks, move endpoints and EVPN event timestamps. They identify the recorded environment and which claims come from the run analysis rather than the clocks.

## Bulk input and policy reloads

The [reload-stall harness](../../bench/scale/reloadstall/README.md) ran five probe-enabled control legs on `7d24a5ac3`, with 700 route-server clients and 400,400 base IPv4 prefixes in total. One session outside the fleet sent the unrelated UPDATE; another witnessed it or a newer UPDATE. Each cell is the longest send-to-witness wait in that window, in milliseconds. The bulk window includes the extra announcements, intervening time and withdrawals.

| Control leg | Bulk | Reload A | Reload B |
| --- | ---: | ---: | ---: |
| A/A 1 | 119.125 | 52.223 | 53.924 |
| A/A 2 | 122.398 | 57.950 | 49.945 |
| Comparison 1 | 119.454 | 59.263 | 52.161 |
| Comparison 2 | 115.267 | 52.744 | 53.982 |
| Confirmation | 123.411 | 63.995 | 53.031 |

The release candidate `0413cfd82` ran the same harness and shape on December 3, with the first producer sending 200,000 of the base prefixes and matched probe-on and probe-off legs. Three windows were gated at 50 ms and passed; the rest are report-only. Each value is that window's longest send-to-witness wait, in milliseconds:

| Window | Gated | Worst wait |
| --- | --- | ---: |
| Join | yes | 3.640 |
| Flap and rejoin | yes | 15.682 |
| Permanent departure | yes | 11.280 |
| Reload A | no | 59.822 |
| Reload B | no | 45.492 |
| Bulk (announcements through withdrawals) | no | 131.110 |
| Bulk withdrawals | no | 18.112 |

The bulk maximum fell in the announcement phase, and was also the run's overall maximum. The `7d24a5ac3` legs above are the earlier measurement.

In a separate full-change run on instrumented main `afbcac6b6`, all 700 clients changed export policy at each of four reloads, with the same base route count. The per-reload wire maxima ranged from 341 to 363 ms (per-reload p99: 321–343 ms). All four transitions committed; their worst actor slices were 38–49 ms. The roughly 350 ms wait was not one actor turn. Later, on [the shorter commit path](https://github.com/lance0/rustbgpd/pull/3991) (`373b9ff18`), the worst wait inside the transition fence was 21.5 ms, but the whole-reload maximum was 52.6 ms, after commit.

## Unicast and FlowSpec join

One established receiver and 32 joining sessions negotiated IPv4 unicast and IPv4 FlowSpec. The group had 10,000 eligible IPv4 /32s and no FlowSpec rows. On `bdc880276`, with the initial limits message already queued, all 32 joiners shared one replay. Across 50 probes admitted at the first row, admission to RIB application took 98.627–107.057 ms. This is neither wire latency nor CPU time spent building the table.

On `929935ffa`, the first peer received a solo table. A later replay served 31 peers and included the already-applied probe as row 10,001. Neither probe location measured a wait inside that later replay, so the worst wait across the join remains unknown.

## Policy moves with limited clients

The [outbound-limit fix](https://github.com/lance0/rustbgpd/pull/4022) compared main `8bc2a8e53` with the product change at `a489944de`. Each daemon had 32 sessions including two independent probe peers, eight limited movers, eight target group slots and 12,288 base IPv4 rows. Each mover's limit was twice the base count. Forward and restore were measured separately, both with and without an IPv6-unicast startup hold.

* **New destination group:** Across the cold forward and cold restore windows, each leg's worst wire wait ranged from 51.19 to 61.29 ms on main, versus 24.11–31.02 ms with the fix. This measures the entire move window, not the cost of building the cold group alone.
* **Existing destination group:** With at most one changed limited client per command, the largest wire wait was 23.49 ms. Each enforced client move could still walk its whole table.
* **Cost of enforcement:** The fix failed the comparison for cold-forward completion without the startup hold and three memory comparisons on restore into an existing group: peak and settled memory without the hold, and peak memory with it. On confirmation without the hold, cold forward took 149 vs 140 ms and warm restore settled at 119 vs 105 MiB (fix vs main). Main's faster shared path skipped individual enforcement. These comparisons cover only the small mixed fleet; neither a large table nor an all-limited fleet was qualified.

## Private EVPN receivers

On `5c3be7e47`, a shared-host transport harness run sent 150,000 EVPN routes at one 1,024-route UPDATE per 500 ms towards 150 private receivers. Single-message RIB processing took about 1.0, 1.9 and 4.8 s as the per-receiver row count crossed 28,672, 57,344 and 114,688. All receivers reached the same row count in the same message. Those thresholds match growth of the per-receiver outbound table in the source; the run did not instrument individual resizes. This was one diagnostic run, not a controlled timing comparison.
