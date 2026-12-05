### Upgrade notes

- Pre-v1 renames and exit-code changes, old to new. Update scripts,
  dashboards and clients together with the daemon and `rbgp`:
  - Metric `bgp_rpki_vrp_count` → `bgp_rpki_vrps` (same `afi` label and
    values). Replace it in PromQL, recording rules and alerts; the shipped
    [alert rules](../examples/prometheus/rustbgpd-alerts.yml) and
    [Grafana dashboard](../docs/grafana/rustbgpd-overview.json) already use
    the new name. A newer `rbgp doctor` or `rbgp top` reads only the new
    name, so against an older daemon it shows no VRP count.
  - EVPN route-row JSON key `peer` → `peer_address` in `rbgp evpn`,
    `rbgp evpn received`, `rbgp evpn advertised` (`evpn-peer-page-v1`),
    `rbgp evpn explain` and the `route` and `previous_route` objects of EVPN
    events from `rbgp watch` and `rbgp events`.
  - gRPC `AddGuardedFlowSpecRequest.revision` and
    `DeleteGuardedFlowSpecRequest.revision` → `admission_revision`
    (ProtoJSON `admissionRevision`). The field number stays 4, so a binary
    client built against the old schema keeps working. ProtoJSON and grpcurl
    clients must send `admission_revision` (or `admissionRevision`); a JSON
    request that still names `revision` fails with an unknown-field error.
  - `rbgp config diff <candidate>` exit codes: changes present 2 → 1, and
    any error 1 → 2. `config diff --history N` exits 1 for a committable
    preview (was 2) and 2 for an error (was 1); 3 still means rejected.
    `rbgp diff` subcommands now also exit 2, not 1, for an argument error
    found after parsing. `rbgp config plan` keeps 0 / 1 error / 2 changes /
    3 rejected. Upgrade `rs-config-render` with `rbgp`: its activation and
    recovery checks read the new `config diff` codes.
