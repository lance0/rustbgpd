# Soak documentation

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Use the reference documents to plan and record a soak. Completed receipts are
historical evidence: their date, build, shape, and verdict remain bounded to
the run they describe.

## Reference

| Document | Purpose |
|----------|---------|
| [Soak acceptance gates](soak-acceptance-gates.md) | Precommitted pass/fail criteria for soak scenarios |
| [Soak receipt template](soak-receipt-template.md) | Reusable format for recording pass, fail, and aborted runs |

## Historical receipts

| Document | Scope |
|----------|--------------|
| [EVPN route-reflector 24-hour soak, 2026-10-12 (PASS)](soak-evpn-rr-24h-2026-10-12.md) | Run on the v0.77.0 tag; 150 clients × 37,250 reflected Type 2/5 routes each; all 1440 epochs converge exactly through 288 client flaps and 48 reloads; every gate passes on the on-host verdict; flat 2.15 GB hold RSS |
| [Gate 8b 24-hour BUM-state soak](soak-gate8b-24h-bum-state.md) | BUM-state validation across repeated DF role flips |
| [Gate 8b MAC-churn 10-hour soak](soak-gate8b-mac-churn-10h-leak.md) | Attribute-intern behavior under MAC mobility and DF flips |
| [Gate 8b MAC-churn 1-hour soak](soak-gate8b-mac-churn-1h.md) | Dry run for the longer MAC-churn gate |
| [Gate 8b MAC-churn 24-hour soak](soak-gate8b-mac-churn-24h.md) | Sustained MAC churn and DF role flips |
| [Gate 9 slice 6 24-hour symmetric IRB soak](soak-gate9-slice6-24h-symmetric-irb.md) | Interface-less symmetric IRB under churn |
| [Inject-churn with owner leases 24-hour soak, 2026-10-21 (PASS)](soak-inject-churn-lease-24h-2026-10-21.md) | Run on unreleased `536b53867`; 4 owners × 512 leased keys under unowned injection churn; all 125 lease flaps expire inside the deadline bound, all 250 stale renewals refused, every `/readyz` probe 200; flat RSS |
| [M33 50k-route EVPN scale soak](soak-m33-evpn-scale-10h-leak.md) | Attribute-intern behavior at 50,000 EVPN routes under churn |
| [M37 local-origination MAC-churn 24-hour soak](soak-m37-local-origination-churn-24h.md) | Local MAC origination under bounded bridge-FDB churn |
| [M67 link-drain churn 24-hour soak](soak-m67-link-drain-24h-evpn-leak.md) | Attribute-intern behavior under link drain and MAC mobility |
| [Route-reflector flagship 24-hour soak, 2026-08-17 (PASS)](soak-rr-flagship-24h.md) | Run on unreleased `a88666c41`; route reflection under churn |
| [Route-reflector flagship 24-hour soak, 2026-09-28 (PASS)](soak-rr-flagship-24h-2026-09-28.md) | Run on the v0.73.0 tag; every gate passes on the on-host verdict; terminal reflected delivery exact at 99,900 non-self prefixes per observer after 5,493,035 churn cycles; zero flaps |
| [Route-server flagship 24-hour soak, 2026-08-16 (PASS)](soak-rs-flagship-24h.md) | Run on unreleased `a88666c41`; reload and maximum-prefix behavior under sustained load |
| [Route-server flagship 24-hour soak, 2026-09-11 (FAIL)](soak-rs-flagship-24h-2026-09-11.md) | Reload, maximum-prefix, and management-plane load; management read timeouts and missed metrics slots |
| [Route-server flagship 24-hour soak, 2026-09-12 (FAIL)](soak-rs-flagship-24h-2026-09-12.md) | Reload, maximum-prefix, and management-plane load; missed metrics slots only |
| [Route-server flagship 24-hour soak, 2026-09-14 (PASS on reanalysis)](soak-rs-flagship-24h-2026-09-14.md) | Qualifying run on v0.70.0; passes under the reload-window cadence rule; original verdict failed the zero-miss cadence rule only |
| [Route-server flagship 24-hour soak, 2026-09-21 (PASS)](soak-rs-flagship-24h-2026-09-21.md) | Qualifying run on the v0.71.0 tag; every gate passes on the on-host verdict; slowest `policy stats` read 1,969 ms, 31 ms under its 2 s deadline |
| [Route-server flagship 24-hour soak, 2026-09-24 (FAIL)](soak-rs-flagship-24h-2026-09-24.md) | Run on the v0.72.0 tag; fails management correctness only: one of 17,556 `policy stats` reads expired at its 2 s deadline inside a reload commit (daemon `DEADLINE_EXCEEDED`, import stage); every other gate passes |
| [Route-server flagship 24-hour soak, 2026-09-26 (PASS)](soak-rs-flagship-24h-2026-09-26.md) | Run on untagged main `292c32b39` with owner-published counter reads; every gate passes on the on-host verdict; all 17,551 `policy stats` reads `ok`, slowest 1,099 ms; covers that SHA, no release tag |
| [Route-server flagship 24-hour soak, 2026-09-29 (FAIL)](soak-rs-flagship-24h-2026-09-29.md) | Run on the v0.73.0 tag; fails the doctor assertion and management correctness on one `rbgp doctor` run of 147 (exit 2, red non-peer check, check name not retained) inside a trip re-establishment and reload window; every other gate passes |
| [Route-server flagship 24-hour soak, 2026-10-04 (PASS)](soak-rs-flagship-24h-2026-10-04.md) | Qualifying run on the v0.74.0 tag; every gate passes on the on-host verdict; all 140,192 management operations `ok`, including 146 `rbgp doctor` runs; one isolated readiness latency sample (578 ms) inside a reload window |
| [Route-server flagship 24-hour soak, 2026-10-06 (PASS)](soak-rs-flagship-24h-2026-10-06.md) | Qualifying run on the v0.75.0 tag; every gate passes on the on-host verdict; all 140,185 management operations `ok`, including 146 `rbgp doctor` runs; two isolated readiness latency samples (962 ms and 704 ms), each inside a reload window; peak RSS 641.2 MB in a reload window, cause not established |
| [Route-server flagship 24-hour soak, 2026-10-11 (PASS)](soak-rs-flagship-24h-2026-10-11.md) | Qualifying run on the v0.76.0 tag; every gate passes on the on-host verdict; all 140,256 management operations `ok`, including 146 `rbgp doctor` runs; two isolated readiness HTTP 503 samples, each shortly after a reload completed; peak RSS 601.3 MB in a reload window |
| [Route-server flagship 24-hour soak, 2026-10-26 (PASS)](soak-rs-flagship-24h-2026-10-26.md) | Run on the v0.80.1 tag; PASS, [rescored under the split management gate](soak-rs-flagship-24h-2026-10-26.md#amendment-2026-10-26-rescored-under-the-split-management-gate): all 22 gates pass with 1 tolerated availability miss, one `rbgp doctor` run of 147 whose `daemon.healthy` check missed the 200 ms peer-manager probe deadline during reload 28; zero management correctness failures and zero readiness failures; peak RSS 680.0 MB in a reload window |
| [Route-server flagship 24-hour soak, 2026-10-28 (PASS)](soak-rs-flagship-24h-2026-10-28.md) | Opportunistic run on untagged main `110dd43f9`, not a release qualification; all 22 gates pass on the on-host verdict with 0 management correctness failures and 0 availability misses; all 147 `rbgp doctor` runs `ok` and 0 bad `/readyz` samples on the host where the v0.80.1 run had its doctor miss; peak RSS 656.5 MB |
| [Route-server flagship 24-hour soak, 2026-11-01 (PASS)](soak-rs-flagship-24h-2026-11-01.md) | Run on the v0.81.0 tag; all 22 gates pass on the on-host verdict with 0 management correctness failures and 0 availability misses; all 147 `rbgp doctor` runs `ok` and 0 bad `/readyz` samples; peak RSS 698.8 MiB in a reload window; between-reload maximum 581.8 MiB against 554.0 MiB on v0.80.1, cause not established |
| [Route-server flagship 24-hour soak, 2026-11-08 (PASS)](soak-rs-flagship-24h-2026-11-08.md) | Run on the v0.82.0 tag; all 22 gates pass on the on-host verdict with 0 management correctness failures and 1 tolerated availability miss, one `rbgp doctor` run of 147 that hit its 5 s timeout inside reload 27's window; 0 bad `/readyz` samples; peak RSS 671.8 MiB in a reload window; late slope −0.03 MiB/h |
| [Route-server flagship 24-hour soak, 2026-12-20 (PASS)](soak-rs-flagship-24h-2026-12-20.md) | Run on untagged main `aa38905a8`; all 22 gates pass on the on-host verdict with 0 management correctness failures and 0 availability misses; 147 of 147 `rbgp doctor` runs `ok`; 0 bad `/readyz` samples; peak RSS 680.0 MiB; late slope −2.22 MiB/h; same receipt records a one-hour v0.88.0 release-build run (22/22 gates, 6 reloads, 2 trips; slopes not evaluated) |
| [Route-server flagship 24-hour soak, 2026-12-22 (PASS)](soak-rs-flagship-24h-2026-12-22.md) | Run on untagged main `64029ebe4` with neighbor churn on (one FlowSpec rule and one dynamic Graceful Restart neighbor cycle after each reload); all 23 gates pass on the on-host verdict with 0 management correctness failures and 0 availability misses; 147 of 147 `rbgp doctor` runs `ok`; 0 bad `/readyz` samples; peak RSS 684.9 MiB; late slope −0.50 MiB/h; covers that commit, no release tag |
| [Route-server flagship 24-hour soak, 2026-12-24 (PASS)](soak-rs-flagship-24h-2026-12-24.md) | Run on untagged main `4cb465b36` with neighbor churn on; all 23 gates pass on the on-host verdict with 0 management correctness failures and 0 availability misses; 147 of 147 `rbgp doctor` runs `ok`; 0 bad `/readyz` samples; peak RSS 693.4 MiB; late slope +2.18 MiB/h; covers that commit, no release tag: v0.90.0 has one more runtime fix, which this run did not have |
