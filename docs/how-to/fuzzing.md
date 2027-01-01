# Fuzzing

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

rustbgpd fuzzes untrusted decode surfaces with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer). There are
eight fuzz crates, one per fuzzed workspace crate:

- `crates/bfd/fuzz` — the BFD control-packet codec and session (`rustbgpd-bfd`)
- `crates/cli/fuzz` — the `rbgp diff snapshot from-bmp`, `from-mrt` and
  `from-bgp` capture adapters and NDJSON snapshot parser, BIRD/FRR/GoBGP
  configuration importers (`rustbgpctl`), plus the daemon's gRPC request parsers,
  configuration loader, reload diff/classification, gNMI dial-out path parser,
  and readers of startup state files and configuration history
- `crates/wire/fuzz` — the BGP wire codec (`rustbgpd-wire`)
- `crates/policy/fuzz` — the `.rpol` policy-language frontend
  (`rustbgpd-policy`)
- `crates/evpn/fuzz` — EVPN route-target parsing (`rustbgpd-evpn`)
- `crates/fsm/fuzz` — OPEN validation and capability negotiation
  (`rustbgpd-fsm`)
- `crates/mrt/fuzz` — the MRT snapshot and warm-bundle readers
  (`rustbgpd-mrt`)
- `crates/rpki/fuzz` — the RTR PDU codec and client (`rustbgpd-rpki`)

The daemon's BMP crate (`crates/bmp`) is encode-only — rustbgpd never decodes
BMP from the network — so it has no fuzz surface. The offline BMP capture
reader behind `rbgp diff snapshot from-bmp` is fuzzed through `crates/cli/fuzz`.

## Targets

| Target | Crate | Covers | Property |
|---|---|---|---|
| `decode_bfd_control` | bfd | RFC 5880 mandatory control-packet section and discard rules | decoder never panics; inputs are capped at 256 bytes |
| `bfd_session` | bfd | the BFD session over a sequence of control packets, timer expirations and administrative shutdown | state, detection time, Poll/Final and transmit rate match a separate model of RFC 5880 §6.8 |
| `decode_message` | wire | Full message framing: header, marker, per-type dispatch (OPEN, UPDATE, NOTIFICATION, KEEPALIVE, ROUTE-REFRESH), and RFC 9003 shutdown communication extraction from received NOTIFICATION data (including one RFC 8538 Hard Reset envelope) | never panics; extraction is deterministic, bounded to 255 octets, and agrees with the direct payload decoder |
| `decode_update` | wire | UPDATE body + path attributes, incl. MP_REACH/MP_UNREACH for every family (unicast, VPNv4/v6 RD+label stacks, EVPN, BGP-LS NLRI + attr 29 TLVs, RTC, FlowSpec, labeled-unicast), 2/4-octet AS_PATH, Add-Path across all families, plus RFC 7606 semantic validation | never panics; the End-of-RIB family and the MP_REACH_NLRI route test match a separate reading of the raw attributes |
| `decode_open` | wire | OPEN body + the full optional-parameter/capability codec (MP-BGP, Add-Path, ORF, unknown caps) | lossless round-trip |
| `decode_route_refresh` | wire | ROUTE-REFRESH body, RFC 7313 subtypes, RFC 5291 ORF section (Address-Prefix entries, raw/malformed group preservation) | lossless round-trip |
| `decode_flowspec` | wire | RFC 8955/8956 FlowSpec NLRI, both AFIs, plus VPN FlowSpec (SAFI 134) for both AFIs | never panics; a decoded VPN FlowSpec NLRI re-encodes and decodes back to the same rules |
| `decode_evpn` | wire | EVPN route types 1–6 (RFC 7432/9136/9251) | value round-trip |
| `encode_evpn` | wire | Constructor-space EVPN encode (inputs the decoder alone cannot reach) | encode is a function |
| `encode_update` | wire | Bounded canonical structured IPv4 UPDATEs with encoder-admitted path attributes and NLRI | full encode length is exact; decode consumes all bytes with no malformed attributes; canonical value and re-encoding are stable |
| `decode_bgpls` | wire | RFC 9552 BGP-LS NLRI (+ VPN flavor) and attr-29 TLVs, plus every topology accessor the ORR topology build reads (node keys, link descriptors, IP reachability, metrics) | value round-trip (the M73 byte-fidelity promise, generalized); accessors never panic |
| `decode_vpn` | wire | VPNv4/VPNv6 NLRI: RD, label stacks, RFC 8277 §2.4 withdraw compatibility parsing | value round-trip (preserve-verbatim promise) |
| `decode_labeled` | wire | RFC 8277 labeled-unicast (SAFI 4), announce + withdraw, legacy + Add-Path | announce: lossless round-trip; withdraw: second-generation idempotence (the encoder normalizes to the 0x800000 compatibility field by design) |
| `decode_rtc` | wire | RFC 4684 RT-Constrain NLRI (AFI 1/SAFI 132), default + 32..96-bit prefixes | lossless round-trip |
| `parse_rd` | wire | Route Distinguisher `FromStr` | Display→FromStr lossless |
| `rpol_compile` | policy | `.rpol` lexer, parser, typechecker, lowering, and the in-language `test`-block runner (eval engine on fuzzer-authored programs) | returns `Diagnostics`, never panics/aborts/hangs |
| `dataset_parse` | policy | operator-fed prefix, ASN, and community dataset text, including comments and malformed lines | returns a result, never panics/aborts/hangs |
| `compile_chain` | policy | bounded valid mixed TOML and `.rpol` chains with indexed sets, regexes, and datasets | compilation returns and every recursively remapped ID resolves in the merged tables |
| `explain_walk` | policy | bounded valid mixed TOML and `.rpol` chains plus owned route recipes | trace length is bounded by the walkable policies, Deny is terminal, and the trace verdict agrees with live evaluation |
| `rpol_format` | policy | `.rpol` formatter over sources accepted by the policy compiler, including comment-rich policies | formatting succeeds, is idempotent, and leaves the compiled policy unchanged; comments and tokens are preserved by the formatter's own verification |
| `rpol_graph` | policy | `.rpol` import graphs over small file sets: self-imports, cycles, missing files, `.`/`..` path segments, and root confinement | repeated loads return the same module graph or first error; no module or error source is outside the policy root; never panics or hangs; inputs are capped at 8,192 bytes |
| `parse_rt` | evpn | Route Target `FromStr` and extended-community projection over arbitrary bytes, plus MAC, ESI, and kernel ownership-stamp operator text | Display→FromStr lossless; the RFC 4360 type/subtype projection agrees with an independent rule and accepted values round-trip through their canonical community; accepted MAC/ESI/stamp forms keep their fields and round-trip |
| `snapshot_reader_drain` | mrt | arbitrary MRT `TABLE_DUMP_V2` framing plus arbitrary records after a valid empty peer-index table, and BGP4MP/BGP4MP_ET recorded-message framing | reader construction, snapshot iteration, and recorded-message iteration never panic; each recorded message is whole and of a relevant type, and the record counts add up |
| `warm_bundle_manifest` | mrt | real owner-checked `manifest.json` load through JSON decoding, V1 structure, boot identity, freshness, and safe snapshot lookup/error handling, plus publication and reload of the same bytes as a content-addressed snapshot | loader and publisher never panic; accepted snapshots reload byte-for-byte |
| `mrt_compressed` | mrt | gzip-compressed `TABLE_DUMP_V2` snapshots (`decompress_if_gzip`), multi-member gzip `BGP4MP` recordings (`MessageReader`), unpacked-size caps, and bzip2/unknown magic refusal | unpacked output never exceeds the configured cap; `DecompressedTooLarge` fires at `len - 1`; single-member gzip round-trips match `SnapshotReader`; two-member gzip matches uncompressed `MessageReader`; bzip2 magic passes through without panicking; inputs are capped at 65,536 bytes |
| `decode_rtr_pdu` | rpki | RFC 8210 / 8210bis PDU framing and all supported payloads | decoder never panics; campaign inputs are capped at 65,535 bytes |
| `rtr_transaction` | rpki | the RTR client and the VRP manager against a model cache: full and incremental answers, session restarts, version fallback, errors, silence, PDUs between queries, broken and arbitrary PDUs, under virtual time | after each answer the published VRP and ASPA tables equal the model cache's data at the last complete transaction; queries name that session and serial; data outlives a lost cache until the expire interval and no longer |
| `open_negotiation` | fsm | `validate_open` on a peer's OPEN with raw capabilities against generated local settings | refused exactly when an RFC rule is broken, with a matching subcode; families, hold time, Add-Path directions, role and restart settings follow from both sides |
| `ribsnap_convert` | cli | the same in-memory conversion `rbgp diff snapshot from-mrt` and `from-bmp` run after reading the file: `TABLE_DUMP_V2` records and attributes; BMP framing, per-peer headers, Peer Up OPENs, statistics, and embedded UPDATE folding | each conversion returns a refusal or a snapshot, never panics; a snapshot's trailer counts its route records, and the comparison reader reads all of them; inputs are capped at 65,536 bytes |
| `session_capture` | cli | `rbgp diff snapshot from-bgp`: TCP rows, the OPEN exchange, and folding of VPN and EVPN UPDATEs, as capture text or as UPDATE bodies behind a generated handshake | a converted session is read back in full by the comparison reader, without a repeated key; TCP segments and retransmissions do not change it; sending every UPDATE twice does not change it; withdrawing every listed route leaves none; inputs are cut at 6,144 bytes |
| `ribdiff_snapshot` | cli | the `rbgp diff` NDJSON snapshot parser: header/trailer completeness, schema v1/v2 unicast and v3 VPN/EVPN session records, family/peer filters, and byte/route caps | arbitrary line streams return a complete snapshot or a refusal, never panic or exceed caps; filters cannot make a truncated snapshot complete; producer goldens keep their route counts; inputs are capped at 65,536 bytes |
| `gnmi_path` | cli | the `[gnmi_dialout]` gNMI xpath parser and subscription construction, checked against the shared dial-in STREAM validator for SAMPLE and ON_CHANGE | arbitrary UTF-8 parses or refuses without panicking; accepted elements and key names are non-empty; dial-out construction and dial-in validation agree on every path; inputs are capped at 65,536 bytes |
| `import_bird` | cli | BIRD configuration text through `import_source` and `detect_format` | repeated imports produce identical TOML, report text, and exit code; a clean import is accepted by the daemon config loader; each parsed neighbor's AS number, hold time, prefix limits, reflector-client and graceful-restart settings are emitted or reported; never panics; inputs are capped at 65,536 bytes |
| `import_frr` | cli | FRR configuration text through `import_source` and `detect_format`, including deactivated address families | repeated imports produce identical TOML, report text, and exit code; a clean import is accepted by the daemon config loader; each parsed neighbor's AS number, hold time, prefix limits, reflector-client and graceful-restart settings are emitted or reported; a source-deactivated family is absent; never panics; inputs are capped at 65,536 bytes |
| `import_gobgp` | cli | GoBGP configuration text through `import_source` and `detect_format` | repeated imports produce identical TOML, report text, and exit code; a clean import is accepted by the daemon config loader; each parsed neighbor's AS number, hold time, prefix limits, reflector-client and graceful-restart settings are emitted or reported; never panics; inputs are capped at 65,536 bytes |
| `config_load` | cli | daemon TOML configuration loading, diagnostics, validation, advisories, and canonical persistence/reload; external policy and credential paths are skipped | repeated loads are identical; accepted configs persist through the daemon renderer and reload to the canonical equivalent; inputs are capped at 65,536 bytes |
| `config_diff` | cli | accepted configuration pairs through reload diff, SIGHUP and transaction classification; split by a `---` line, or one config for self-diff/order checks | self-diffs are empty; documented order-independent collections keep the same classification when reordered; A-with-B and B-with-A name the same settings; two configurations without a reported change are equal, apart from the order of those collections and defaults that one of them states explicitly; never panics; inputs are capped at 65,536 bytes |
| `api_ingress` | cli | gRPC requests as their handlers decode and validate them: event filters, route distinguishers, policy definitions, path and FlowSpec injection, route and FIB queries, neighbor creation, soft reset, gNMI subscriptions, signed list page tokens, bearer-token text, and mTLS DER principal extraction; plus the event JSON formatter | a refusal is a client error with a message; an accepted policy, path or FlowSpec rule reads back as the request stated it; a signed page token is bound to its list kind and scope and re-encodes to the same key; accepted principals and tokens stay within their documented shape; inputs are capped at 65,536 bytes |
| `render_exchange` | cli | arouteserver template-context and IXP Manager exchange documents through the route-server configuration renderer; checked-in fixtures are embedded as structured-mutation bases | a render either refuses or materializes a configuration that loads through the daemon loader with the input's members, AS numbers, passwords, prefix length windows, and origins; inputs are capped at 65,536 bytes |
| `state_file` | cli | daemon startup state files through the real readers: `fib-owned.json`, `blackhole-owned.json`, `gr-restart.toml`, v3 commit-confirm locator/metadata, and v2/v3 configuration history (the first byte selects the surface) | malformed inputs are refused or quarantined exactly as documented; accepted state is deterministic and round-trips through the production writer/reader; a history payload is served only under digests that vouch for it; never panics; inputs are capped at 65,536 bytes |
| `ra_packet` | cli | ICMPv6 Router Advertisement and Router Solicitation validation (RFC 4861 §4.1, §4.2, §6.1.1, §6.1.2): hop limit, source class, length, option TLVs, and the source link-layer address rule | every input returns an accepted message or a documented drop reason deterministically; an accepted RA or RS re-encodes with the fixed template and parses back to the same message; inputs are capped at 2,048 bytes |
| `gobgp_bridge` | cli | GoBGP v3 `AddPathRequest` protobuf and binary NLRI/path-attribute decoding for the RTBH bridge | the same request gets the same answer; refusals are `InvalidArgument` or `Unimplemented` with a message; an accepted announcement or withdrawal carries a canonical prefix within its family and a non-empty deterministic UUID; inputs are capped at 16,384 bytes |
| `read_buffer_framing` | cli | BGP TCP session `ReadBuffer` framing over arbitrary chunk splits and coalesced streams (standard 4,096-byte and RFC 8654 65,535-byte limits) | arbitrary chunk boundaries and fine-grained strides produce the exact same `(Message, raw_pdu)` frames, first `DecodeError`, and remaining tail as one whole read; `has_complete_frame` matches progress; `reset_storage` releases grown capacity; inputs are capped at 65,536 bytes |
| `gnmi_rpc` | cli | gNMI `Set` (normalization, OpenConfig-to-config bridge, TOML validation and classification, read-only tier guard) and `Subscribe` (`ONCE`, `POLL`, `STREAM` `SAMPLE`/`ON_CHANGE`, follow-up frames, slot permits) | refused `Set` requests return deterministic client/precondition codes with messages and leave config and pending-commit state unchanged; read-only listeners always refuse `Set` before invoking the hook; `Subscribe` returns valid deterministic codes, leaks zero permits, and leaves baseline `ONCE` probes unchanged; inputs are capped at 65,536 bytes |
| `metrics_http` | cli | HTTP/1.1 request line and headers of the metrics and health listener (`/metrics`, `/livez`, `/readyz`, `/dp-readyz`) | response status and exact text bodies match an independent reference model; arbitrary chunk splits produce the same response as one whole read; total bytes read never exceed `MAX_REQUEST_LINE` (8,192); emitted responses carry valid HTTP/1.1 framing, `Connection: close`, and exact `Content-Length`; inputs are capped at 65,536 bytes |
| `mcp_jsonrpc` | cli | `rustbgpd-mcp` stdio JSON-RPC 2.0 line framing, oversized-line recovery, MCP handshake, `tools/list`, `tools/call` router, and client-side parameter validation | every stdout line is strict JSON-RPC 2.0 and deterministic; initialized sessions survive malformed lines, batches, and oversized lines to answer a trailing sentinel `ping`; `tools/list` matches `TOOL_METHOD_PATHS`; invalid client-side limits return `-32602`; inputs are capped at 65,536 bytes |
| `commit_confirm_and_receipts` | cli | commit-confirm v3 boot recovery with a raw earlier config (`commit-confirm-v3-prior.toml`, locator, metadata, `undo_sha256`) and route-server renderer receipts (`render-receipt.json`, `activation-receipt.json`, `ixp-manager-lifecycle.json`, `ixp-manager-host-fence.json`) | refused v3 recovery leaves `config.toml` unchanged; accepted revert restores the verified prior config, removes the locator, reloads cleanly, and fails closed on 1-byte raw prior tampering; `recover::status` and dry-run `prune` modify no state files, reject tampered `config.toml`, and fail closed on unreadable receipts, journals, or host fences; inputs are capped at 65,536 bytes |
| `tls_token_log` | cli | TLS certificate/key/CA/CRL PEM files (`CredentialStore` stage/reload and `rustbgpd_tls::client_config`/`server_name`), bearer token files (API, GoBGP bridge, MCP), and `RUST_LOG` / per-peer log-level strings | failed TLS or token reloads leave the active credential generation unchanged and redact secrets; CRL loading fails closed; all three token readers agree on accept vs refuse; `RUST_LOG` warnings contain zero control characters and agree with independent directive parsing and `info` fallback; inputs are capped at 65,536 bytes |
| `netlink_kernel` | cli | kernel `NETLINK_ROUTE` messages across route, link, neighbor, bridge FDB, raw `nexthop_raw` dumps, and raw `RTM_NEWVLAN` tunnel dumps | every parser and classifier is deterministic; `NLM_F_DUMP_INTR` fails closed across all dump readers; accepted route prefixes are canonical and never classified as both owned and foreign; `admin_link` and `link_carrier` agree on carrier; `NTF_EXT_LEARNED` IP echoes and non-BGP protocol stamps are rejected; inputs are capped at 65,536 bytes |

"Round-trip" targets assert the promise the interop labs pin for specific
bytes (M73 BGP-LS byte fidelity, M74 VPN preserve-verbatim) over the whole
reachable input space: decode → encode → decode must reproduce the value.

## Reviewing the nightly pin

Review `fuzz/rust-nightly.txt` monthly and whenever a workspace lockfile or
minimum Rust version update causes a fuzz build to fail. Choose a dated nightly
with the Linux x86-64 toolchain available. Run
`python3 scripts/check_fuzz_toolchain_pin.py`, seed the fuzz lockfiles, then
build and run every target in `just fuzz-list` on a fixed input before adopting
the new pin.

## Running locally

Requires the reviewed nightly in `fuzz/rust-nightly.txt` and cargo-fuzz 0.13.2
(`cargo install cargo-fuzz --version 0.13.2 --locked`). From the repository root:

```sh
rustup toolchain install "$(cat fuzz/rust-nightly.txt)"
just fuzz-list
mkdir -p crates/wire/fuzz/corpus/encode_update
just fuzz wire encode_update fuzz/corpus/encode_update fuzz/seeds/encode_update -- -max_total_time=300 -max_len=4096
```

The recipe selects the pinned toolchain and changes to the target's owning
crate. Corpus and artifact paths are relative to that crate, and libFuzzer
needs the corpus directory to exist. Choose another
crate and target from `just fuzz-list`, with its appropriate input bound.

Without just, select the same toolchain and seed the fuzz lockfiles from the
workspace lockfile before changing directories:

```sh
export RUSTUP_TOOLCHAIN="$(cat fuzz/rust-nightly.txt)"
fuzz/seed-fuzz-lockfiles.sh
cd crates/wire
cargo fuzz list
mkdir -p fuzz/corpus/encode_update
cargo fuzz run encode_update fuzz/corpus/encode_update fuzz/seeds/encode_update -- -max_total_time=300 -max_len=4096
```

A crash writes a reproducer under `fuzz/artifacts/<target>/`. From the owning
crate with the pinned toolchain selected, replay and minimize it:

```sh
cargo fuzz run <target> fuzz/artifacts/<target>/<file>
cargo fuzz tmin <target> fuzz/artifacts/<target>/<file>
```

## Corpus layout

- `crates/<crate>/fuzz/seeds/<target>/` — small, hand-pinned seed inputs, **tracked in git**
  (golden wire bytes from the test suite, `.rpol` files from the interop
  configs). Fix any fuzzer-found bug by adding its minimized reproducer here
  as a regression seed.
- `crates/<crate>/fuzz/corpus/<target>/` — the growing machine-generated corpus,
  **gitignored**; local runs grow their own from the seeds. The nightly wire
  campaign installs either a validated prior `main` bundle or an exact copy of
  the tracked wire seeds before running.
- `crates/wire/fuzz/bgp.dict` — reviewed BGP marker, message, attribute, and
  AFI/SAFI byte tokens. Nightly and hosted builders pass it to the 12 binary
  wire targets; the textual `parse_rd` target does not use it.

The nightly wire bundle is an availability optimization, not a source of
truth. `scripts/fuzz_corpus_cache.py` restores it into runner-temporary staging
and accepts only the exact 13 target directories, one level of regular files,
each target's reviewed `max_len`, a byte-matching sorted SHA-256 manifest, at
most 20,000 files, and at most 16 MiB. A miss or cache-service outage is
reported and falls back to tracked seeds. If a matched bundle is incomplete,
unexpected, over a bound, or does not match its manifest, the campaign stops
before installing it. After a successful run, the same helper seals a fresh
staging bundle; a corpus crossing either aggregate cap simply skips saving.
Only scheduled or manually dispatched runs on `main` can save, and save-service
availability does not change the result of the completed test campaign.

## CI

`.github/workflows/fuzz.yml` runs nightly (04:00 UTC) and on manual
dispatch: every target in all eight fuzz crates for 60 seconds each, starting
from tracked seeds or the validated prior wire corpus. The targets take one
minute each, and building the fuzz crates about 30 more, inside the job's 90-minute
bound; a run that reaches the bound saves no corpus. The job does not cancel
an older lineage writer and retains failure artifacts for 14 days. Budget choice:
all targets briefly rather than a rotating subset — every surface gets
nightly coverage and the whole job stays bounded by per-target timers.

`.github/workflows/fuzz.yml` is the sole scheduled fuzz campaign.
`.github/workflows/clusterfuzzlite.yml` is an on-demand integration receipt:
manual dispatch runs the official address-sanitized `code-change` actions with
a 300-second total fuzzing budget and a 180-minute cold-start job bound. It does
not run on pull requests and is not a required merge check. No external storage
repository or long-lived PAT is configured.

That split is based on the PR #1061 commissioning receipt, not an estimate.
[Run 29855791034](https://github.com/lance0/rustbgpd/actions/runs/29855791034)
at head `ee41f8f3` was intentionally cancelled after 40m42s: runner acquisition
took 12s, the exact inventory took about 2s, the address-sanitized build passed
in 14m14s, and `run_fuzzers` listed all 17 targets but completed only three and
was waiting for the fourth target's corpus when the job was cancelled after a
further 25m38s. Each completed target spent about 6m42s waiting for its absent
corpus artifact before roughly 18s of fuzzing. ClusterFuzzLite's 300 seconds is
a total engine budget, not a job wall-clock budget; targets run sequentially
and corpus, setup, and cleanup sit outside it. A cold extrapolation is about
134 minutes for the 14-minute build, 17 artifact waits, and five total fuzzing
minutes, so the manual job uses a conservative 180-minute bound. That observed
cost rejected ClusterFuzzLite as a PR critical-path check. No crash was
deliberately injected into a PR: crash injection is not required to establish
that scheduling decision. Manual runs retain ClusterFuzzLite's SARIF output and
crash-artifact handling.

Scheduled ClusterFuzzLite batch/prune operation remains out of scope. Its
GitHub artifact backend treats corpus download and upload failures as non-fatal,
which cannot meet rustbgpd's fail-closed corpus-reuse rule. ClusterFuzzLite's
Rust integration also documents AddressSanitizer as the only supported
sanitizer, so the manual workflow does not claim unsupported coverage mode.

`scripts/check_fuzz_target_inventory.py` gates the exact target inventory (`scripts/check_fuzz_target_inventory.py --print-targets` lists it) in
the ordinary PR/push `CI / core` job (which feeds the aggregate `CI / check`
result), before a manual ClusterFuzzLite build,
and again inside the shared fuzzer build path. It compares cargo metadata and
`fuzz_targets/*.rs` against an explicit globally-unique inventory, including
both MRT targets. Its mutation tests remove every manifest target and every
source target one at a time and inject empty, failed, and source-redirected
enumeration, an unexpected fuzz crate, and a cross-crate target-name collision,
so the fail-closed behavior is itself CI-proved. The same gate pins the complete
wire seed path and byte inventory, dictionary bytes and target enrollment, and
the cache's branch guard, staging, versioned keys, caps, manifest validation,
step order, and outage behavior.

## When the nightly goes red

The nightly steps run in order — wire, policy, EVPN, MRT, BFD, RTR, OPEN, CLI — and the
first failing step ends the job. **Every later crate is skipped and the wire
corpus is not sealed**, so a red night costs coverage well beyond the target
that actually failed. Triage it rather than waiting to see whether it clears.

### Read the run

```sh
gh run list --workflow fuzz.yml --limit 10
gh run view <run-id> --log-failed
```

The failing step names the crate. Inside it, find the line that says what
stopped:

- `panicked at fuzz_targets/<target>.rs:<line>` followed by
  `ERROR: libFuzzer: deadly signal` — a crash, with a reproducer.
- `ERROR: libFuzzer: out-of-memory` or `ERROR: libFuzzer: timeout` — investigate
  the reproducer, target bounds, and runner load. These can reveal excessive
  resource use in the library or harness; they do not by themselves establish
  a network-reachable defect.
- Build or launch errors — inspect the compiler diagnostics, command exit, and
  libFuzzer startup output. A missing `Running fuzz/target/...` line alone does
  not prove no target ran: output can differ or a target can fail early.

A crash prints its input twice: as `Test unit written to
fuzz/artifacts/<target>/crash-<sha1>` and as a `Base64:` line. The run's
`fuzz-crashes` artifact holds the same files for 14 days.

### Separate an environment failure from a finding

`fuzz/rust-nightly.txt` pins the toolchain, so an upstream compiler regression
cannot reach the campaign on its own — it arrives only with a deliberate pin
bump. Unchanged source can still fail on newly generated inputs. Use the failing
step and build/launch evidence to distinguish a finding from a runner, install,
or cache failure; do not infer the cause from the absence of a code change.
A corpus cache miss or cache-service outage is not a failure at all: the
campaign reports it and falls back to tracked seeds by design.

### Reproduce it locally

Recover the input from the log or download the artifact. Starting at the
repository root, replay it in the owning crate (wire in this example):

```sh
printf '%s' '<the Base64: value>' | base64 -d > /tmp/crash-input
export RUSTUP_TOOLCHAIN="$(cat fuzz/rust-nightly.txt)"
fuzz/seed-fuzz-lockfiles.sh
cd crates/wire
cargo fuzz run <target> /tmp/crash-input
cargo fuzz tmin <target> /tmp/crash-input   # minimize before pinning
```

`just fuzz-list` enumerates every target across the fuzz crates, and
`just fuzz <crate> <target>` runs one target's campaign when you want to search
near a finding instead of replaying a single input.

### Decide what kind of bug it is

Read the panic text, not just the target name.

- **The message is one of the harness's own `expect` or `assert` strings.**
  Trace the input and the asserted contract. The generator may have built an
  invalid value, or the assertion may expose an encoder/decoder contract bug.
  Fix the generator only after confirming the library correctly rejects the
  value; preserve assertions that catch valid-input failures.
- **The panic comes from library code** — an index out of bounds, an `unwrap`
  on `None`, a slice range, an arithmetic overflow. Trace the library contract
  and fix the defect there when the input is admitted. Establish network
  reachability separately: constructor targets also exercise structured values.

Either way, check every sibling site that shares the constraint before closing
it. In September 2026 the `encode_update` harness generated AS 0, which the
encoder rejects under RFC 7607; one night surfaced the `AS_PATH` site and the
next surfaced `AGGREGATOR` from the same root cause. One commit closed both
([#2239](https://github.com/lance0/rustbgpd/pull/2239)), but the second red
night was avoidable.

### Land the fix

Add the minimized reproducer to `crates/<crate>/fuzz/seeds/<target>/` so every later campaign
starts from it, and add an ordinary Rust regression test beside the code for a
library bug. The seed proves the input no longer crashes; the test states the
behavior now expected. For wire seeds, also update the existing path and byte/hash
inventory in `scripts/check_fuzz_target_inventory.py`, then run that checker and
its companion `scripts/test_check_fuzz_target_inventory.py` tests.

### File, or note and move on

File an issue when the finding is in library code, when it is reachable from
network bytes, or when the same failure returns after a fix. Note the run ID
and the resolving commit and move on when the red was an infrastructure
cancellation, a cache outage, or a failure that a commit already on `main`
resolves. Record the outcome either way: an unrecorded red night looks
identical to one nobody noticed, and it hides the crates that never ran.

## OSS-Fuzz eligibility outcome and shared build

The standard OSS-Fuzz project files are staged in `fuzz/oss-fuzz/`
(`project.yaml`, `Dockerfile`, `build.sh`). OSS-Fuzz and ClusterFuzzLite both
delegate to `fuzz/build-fuzzers.sh`, which validates and builds all eight fuzz
crates with `cargo fuzz build -O --debug-assertions`. The crates share one
Cargo target directory so compatible sanitizer build-std and dependency
artifacts can be reused across crate builds. The integration ships each
`crates/<crate>/fuzz/seeds/<target>/` directory as a `<target>_seed_corpus.zip`.
Both hosted builders install the reviewed nightly named by
`fuzz/rust-nightly.txt`; this avoids depending on the older compiler bundled
in the upstream Rust builder image and must remain at or above the workspace
MSRV. They also install cargo-fuzz 0.13.2 explicitly because the Ubuntu 24.04
Rust builder does not bundle it.

The shared build uses one explicit Cargo target directory for all eight fuzz
crates and fails unless every expected executable exists before copying it to
the integration output. Per-target libFuzzer options travel with the binaries,
and the reviewed BGP dictionary travels with all 12 binary wire targets, so
hosted campaigns enforce the same input bounds and token set as the
in-repository harnesses and nightly commands. This is a build-layout invariant,
not a wall-clock performance claim; this change carries no retained benchmark
harness or quantitative build-speed assertion.

[google/oss-fuzz#15874](https://github.com/google/oss-fuzz/pull/15874) was
closed on eligibility, not build correctness: upstream targets projects that
already have a wide user base and judged rustbgpd not mature enough yet. Its
17-target address-sanitized OSS-Fuzz build and check had passed before that
decision. ClusterFuzzLite is the current on-demand hosted fuzzing path; the
OSS-Fuzz files remain ready for a future resubmission if adoption clears the
upstream threshold.

Adding or removing a target now requires deliberately updating the explicit
inventory and its documentation. A new fuzz crate also requires updating the
shared build loop and both integration Dockerfiles.
