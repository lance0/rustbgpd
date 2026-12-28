# Compare route policy with the documented rules

Run on Linux with Python 3.11+, Docker and `python:3.12-slim`. Allow two minutes
with the binaries and image ready. No host network or published ports.

```sh
cargo build --locked --profile ci --bin rustbgpd --bin rbgp
python3 tests/interop/policy-reference/run.py
```

`--bin` selects binaries, `--seed` defaults to 62109, `--live 0` skips Docker,
`--pairs 0` skips offline checks. `--long --live 0` runs the next 20 seeds.
The [language](../../../docs/reference/rpol-language.md) interpreter evaluates
generated terms. Each of 100,000 fixtures has its own policy. Check verdicts,
exact writes, errors and source-term coverage before and after formatting.
Counts show guard hits/misses or actions reached/skipped by a false guard.
Require 100 of each at full size. Eight incorrect predictions must fail.

The live test sends 600 IPv4 routes through 300 import and 300 export policies
in each syntax. Compare decoded UPDATEs, explanations and counters, reload a
MED rewrite and restore the chain by API. See the [configuration rules](../../../docs/reference/configuration.md#route-modifications-set-actions)
and [EVPN context](../../../docs/reference/rfc-notes.md). Additional reflector
cases check family, path, source, scalar and community guards, import/export
denial, MED, local preference, prepends and community edits on the wire:

| Family | Additional matches | Next-hop contract |
|---|---|---|
| IPv6 | prefix, next hop | IPv6 rewrite applies, later IPv4 rewrite ignored |
| IPv4 with IPv6 next hop | prefix, next hop | IPv6 rewrite requires negotiated extended next hop; otherwise retain stored IPv4 on iBGP |
| Labeled and VPN | inner prefix | ignore import rewrite, reject export binding, preserve labels and hop |
| Global FlowSpec v4/v6 | destination, absent next hop | ignore rewrites, zero-length hop |
| VPN FlowSpec v4/v6 | export by family and RT, replace RT; no reflection | ignore rewrite, zero-length hop |
| EVPN 1–5 | type, RT where present; prefix only for 5 | ignore import rewrite, reject export binding, preserve VTEP and labels |

The IPv4 FlowSpec trial reflects a 241-octet rule with a two-octet length.
For external EVPN type 5, both receivers must see the original VTEP and VXLAN
encapsulation. Only the route-server member keeps non-transitive Link Bandwidth.
The RTR trial changes origin and provider records with the filter on import,
then repeats with the filter on export while every route stays selected.

Other cases change RTR records, dataset files, policy bindings and neighbor
sets, then reload or reconnect members of a 20-client route server. Dataset
contents require SIGHUP; the API selects preloaded snapshots. Cross-check
unicast rejection history, best path, events and BMP input/output. Check MRT
for post-import unicast and EVPN, not labeled, VPN or FlowSpec. The five-second
RTR test deadline is a lab bound, not a convergence guarantee.
