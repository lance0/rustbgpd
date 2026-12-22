# M104 — current ARouteServer route-server differential

M104 is a sibling of the historical M90 receipt. It does not revise M90 or
replace its evidence. It reuses M90's site inputs, GoBGP member configs, and
11-row announcement corpus read-only while moving the daemon boundary to:

| Component | Exact boundary |
|---|---|
| ARouteServer (1.23.2 leg) | Python package 1.23.2; Docker schema-2 manifest `sha256:ba0e9c0b541c63acf0765a08fd2e09c2bba9dc64af1f5bbdce7819e8d1c34d66`; image config `sha256:4a08ef740f00a119f5897b0f834da9ff172a282c93d47fdff636c3b50c9aec93`; upstream `v1.23.2` commit `85f24252564822556bd93cb9eba1f73d1e8268ea` |
| ARouteServer (1.27.0 leg) | Python package 1.27.0; Docker schema-2 manifest `sha256:1e65330ac82821004912d0fce2e2fcbe93ffd4ebbe100028c139c24e8c9142d8`; image config `sha256:f50b6ada96a9b5022201727ea6b6a4d54297bd180cb5b62f367730930065ef8c` |
| BIRD | 2.19.3 source archive SHA-256 `853ea9e9adc36ea5277c3883c5ceddf06460fc496743dbdbff191975e1f55ebd`, staged by the shared producer before image build; ARouteServer target 2.16; exact runtime version plus `bird -p` before daemon start |
| GoBGP | 4.11.0 release archive SHA-256 `b45eefb6f8cb662740efa99631f14bac23c9ea8cca158843293a3ecb5cbc72b6`; `gobgp` binary SHA-256 `f2a64916729cb019a6b1b8e1ff83cbf2653d93eae1c5ece498e586bf26afab93`; `gobgpd` binary SHA-256 `58127efa0ff1aaeadfbb802c771b18134c401c8c16229b6d3d2ab30935f288b2` |
| rustbgpd | Source contains the post-M103 boundary `350eb813b7a2a71ccfae2084d033253e96419cea`; the driver requires the exact checked-out SHA and records the same-run local `rustbgpd:dev` image ID |
| RTR v2 server (ASPA leg) | In-repo `scripts/rtr-v2-server.py` with `site-aspa/rtr-records.json`, run inside the pinned ARouteServer 1.27.0 image on the containerlab management network; serves RTR v2 ASPA PDU type 11 with 3 ASPA records; no accept timeout, stopped by `containerlab destroy` (M27 labs are stopped the same way; M59 keeps its separate server) |

The ARouteServer manifest is a single linux/amd64 image manifest, not an image
index. The workflow therefore checks its schema, exact config digest, local
image ID, architecture, and installed Python package version independently.
The upstream tag commit is provenance, not a substitute for those runtime
checks.

## Immutable inputs

The driver and the Rust topology contract pin these M90 inputs byte for byte:

| M90 input | SHA-256 |
|---|---|
| `general.yml` | `c47fed81ba4c7b3671d8c3f3a26955037e5cef67e7c7b7650dc9bf3ceaeb214d` |
| `clients.yml` | `08ceca5f9bafb13139538096a94595d075b7a7dae9342deb26d7f5adfc337e1e` |
| `context.yml` | `f979b7b72f9385bf5e10258b967c22da0ec1bd5b214ad9f42197fcd104471eda` |
| `context-sectioned.yml` | `f61c2a6d88aae1bb11c9ea95a4dd73abfb3c2f2577df69316f10d49e436b8790` |
| `announcements.json` | `e55a7faea278b962139a17fe5daf81026761b6eef57cb8bb7807005c12f8164a` |
| `bogons.yml` | `26e7c313a41fd7a854f73c656a77415fd9c2bb9057b625a7592bd436ee26dfe5` |
| `arouteserver.yml` | `c3b85f1af54c437ae50b0d4e1502b3a6e95cb2c4b12c255ac1c90cfc9eec5b19` |
| `bgpq4-stub.sh` | `cebb06da5c9adff5184652bca877ab7956f137c5d9cd425b7c449ad0e950bb84` |
| `policy-explain.toml` | `811634752dee124d80be1b0836c61f1a5f20af32b3c94c7fb48536573fd98030` |
| `prove-context-ingestion.sh` | `584194537db219c5b16dc691c6c89d4ab4ab539e436e86ed2e6022a1cea108a7` |
| `gobgp-m90-member1.toml` | `b7d897cb35aa657d469dbc7c35d9bdff2b346dc7169bcf820a331a06866f33e2` |
| `gobgp-m90-member2.toml` | `1cfea7eee37eb764a5ab8f090d7f3f25d252ed18d8ff0b9b7f9dbf5e2defd329` |
| `gobgp-m90-member3.toml` | `27e3955e743203ba352f177eb5e0899d061520bd14e7c0412a02007073c74f72` |

The corpus remains exactly four accepts and seven rejects. The two member2 IRR
rejects use the executable current term
`client-as64501-1 / reject-irrdb-prefix-filtered`; M104 does not copy the stale
historical `rest` prose from M90's summary.

## Acceptance boundary

The proof is green only when all four checks pass in the same checkout:

1. The unchanged M90 context-ingestion proof finishes exactly 23/23. It runs a
   fresh pinned-image `template-context` dump, requires byte equality with the
   archived sectioned fixture, requires both context shapes to render the same
   12-file tree, and runs strict config plus four policy checks.
2. The M104 live differential finishes exactly 74 passed / 0 failed. It checks
   every runtime/image/config identity before daemon start, renders BIRD for
   target 2.16, requires BIRD 2.19.3 `bird -p`, renders the current rustbgpd
   tree, drives all 11 routes, checks both verdicts, exact rustbgpd
   policy/term attribution and BIRD cause communities for every rejection,
   and requires all six sessions to survive.

3. The M104 1.27.0 leg (`site-1.27/{general.yml,clients.yml,bgpq4-stub.sh}`,
   reusing the same topology, GoBGP member configs, and bogons) finishes exactly
   46 passed / 0 failed. Both daemons are rendered from the same ARouteServer
   1.27.0 site with `blackhole_filtering.client_community`: `member1` (`action:
   add`, `64500:666` + `LC:64500:666:1`), `member2` (`action: replace`,
   `64501:666` + `LC:64501:666:1`), and `member3` (control, no client
   community). For each receiving client, the driver compares the complete
   sorted community set delivered by rustbgpd and BIRD in the member's
   `adj-in` against the exact expected value (including normal non-blackhole
   control routes on all three clients) and requires all six sessions to survive. Passing
   `--red-proof-drop-client-community` (or
   `M104_RED_PROOF_DROP_CLIENT_COMMUNITY=1`) strips the rendered client
   communities from rustbgpd's `config.toml` before startup so the live
   differential fails on the exact divergence.

4. The M104 ASPA leg (`site-aspa/{general.yml,clients.yml,bgpq4-stub.sh,
   rpki_rtr_config.local,rtr-records.json,announcements.json}`) finishes exactly
   40 passed / 0 failed on a fresh deploy. ARouteServer 1.27.0 renders BIRD
   target 2.16 with `rpki_aspa_verification.enabled: true`,
   `reject_invalid: true`, and `rpki_aspas.source: rtr`; the BIRD RTR include
   sets `min version 2`. Both daemons read the same RTR v2 ASPA table and the
   driver compares accept/reject for five routes:

   | Prefix | Wire AS_PATH | ASPA result | Expected | Why |
   |---|---|---|---|---|
   | `198.51.100.0/28` | `64500 64501 64502` | upstream Valid | accept | 64501 authorizes 64500 and 64502 authorizes 64501 |
   | `198.51.100.16/28` | `64500 64503 64502` | upstream Invalid | reject | 64502 authorizes only 64501, not 64503; rustbgpd explain names `reject-aspa-invalid` |
   | `198.51.100.32/28` | `64500 64503` | upstream Unknown | accept | no ASPA record for 64503 |
   | `198.51.100.48/28` | `64500 64504` | upstream Invalid, downstream Valid | reject | 64504 authorizes only 64599; the path has no NotProviderPlus for downstream but is rejected by the stricter upstream algorithm both stacks apply |
   | `198.51.100.64/32` | `64500 64503 64502` + `BLACKHOLE` | upstream Invalid | accept | BIRD's blackhole branch precedes ASPA rejection, and rustbgpd's authorized blackhole import/export terms bypass ASPA; a downstream check would also flag this invalid path, but neither stack rejects the blackhole request |

   ARouteServer's BIRD template calls `aspa_check_upstream(ASPA)` only: a
   route-server client is a lateral peer, not a customer receiving a provider
   route, so the stricter Algorithm for Upstream Paths is the applicable check
   and the template does not render downstream/customer-cone verification or
   RFC 9234 roles. The `198.51.100.48/28` row is the direction contrast: the
   downstream algorithm would accept that path, yet both daemons reject it,
   proving both apply upstream verification to route-server clients.
   Passing `--red-proof-aspa-reject` (or `M104_ASPA_RED_PROOF=1`) sets client
   AS64500_1's `rpki_aspa_verification.reject_invalid` to false in the
   rustbgpd template context only, leaving BIRD's rendered config unchanged;
   the live comparison fails because rustbgpd then accepts the invalid routes
   BIRD rejects.

Any input hash, image identity, source SHA, renderer output, manifest
cardinality, verdict, term, cause, or session delta stops the proof. There is
no golden-update path and the hosted job is single-attempt.

## Local run

Stage the exact BIRD archive and build the three images with the hosted pins:

```bash
work=$(mktemp -d)
.github/scripts/install-bird3.sh \
  --version 2.19.3 \
  --sha256 853ea9e9adc36ea5277c3883c5ceddf06460fc496743dbdbff191975e1f55ebd \
  --prepare-archive "$work/bird-2.19.3.tar.gz"
.github/scripts/install-bird3.sh \
  --version 2.19.3 \
  --sha256 853ea9e9adc36ea5277c3883c5ceddf06460fc496743dbdbff191975e1f55ebd \
  --stage-archive "$work/bird-2.19.3.tar.gz" tests/interop/bird3-archive

docker build --target dev -t rustbgpd:dev .
docker build -t bird:v2.19.3-m104 \
  -f tests/interop/Dockerfile.bird2 tests/interop
docker build --build-arg TARGETARCH=amd64 \
  --build-arg GOBGP_VERSION=4.11.0 \
  --build-arg GOBGP_SHA256=b45eefb6f8cb662740efa99631f14bac23c9ea8cca158843293a3ecb5cbc72b6 \
  -t gobgp:v4.11.0-m104 -f tests/interop/Dockerfile.gobgp-v47 tests/interop
docker pull \
  pierky/arouteserver@sha256:ba0e9c0b541c63acf0765a08fd2e09c2bba9dc64af1f5bbdce7819e8d1c34d66
docker pull \
  pierky/arouteserver@sha256:1e65330ac82821004912d0fce2e2fcbe93ffd4ebbe100028c139c24e8c9142d8
```

Then run both proof halves (plus the 1.27.0 and ASPA legs on fresh deploys):

```bash
M90_ARS_IMAGE='pierky/arouteserver@sha256:ba0e9c0b541c63acf0765a08fd2e09c2bba9dc64af1f5bbdce7819e8d1c34d66' \
  bash tests/interop/m90-differential/prove-context-ingestion.sh

containerlab deploy -t tests/interop/m104-arouteserver-current-rs-differential.clab.yml
M104_EXPECTED_GIT_SHA="$(git rev-parse HEAD)" \
  bash tests/interop/scripts/test-m104-arouteserver-current-rs-differential.sh
containerlab destroy -t tests/interop/m104-arouteserver-current-rs-differential.clab.yml --cleanup

containerlab deploy -t tests/interop/m104-arouteserver-current-rs-differential.clab.yml
M104_EXPECTED_GIT_SHA="$(git rev-parse HEAD)" \
  bash tests/interop/scripts/test-m104-arouteserver-current-rs-differential.sh --leg-1-27
containerlab destroy -t tests/interop/m104-arouteserver-current-rs-differential.clab.yml --cleanup

containerlab deploy -t tests/interop/m104-arouteserver-current-rs-differential.clab.yml
M104_EXPECTED_GIT_SHA="$(git rev-parse HEAD)" \
  bash tests/interop/scripts/test-m104-arouteserver-current-rs-differential.sh --leg-aspa
containerlab destroy -t tests/interop/m104-arouteserver-current-rs-differential.clab.yml --cleanup
```

The offline destructive contract can run without Docker or containerlab:

```bash
bash tests/interop/scripts/test-m104-arouteserver-current-rs-differential.sh \
  --self-test-offline-contract
```
