### Upgrade notes

- `bgp_rib_paced_fallback_total` counts differently. Its rate can rise or fall,
  so review alerts on it:
  - `job="initial_replay"` no longer counts the first table of a client with
    Add-Path send when it goes out in pages. It counts one whose
    pages start over, or that still needs one turn.
  - `job="per_client_best_build",cause="lag"` also counts, once, a build that
    fell behind and took priority over incoming updates. It can still finish.
  - `job="source_departure"` also counts a large restart that takes one turn
    and keeps every route.
  - `job="grouped_resync"` also counts an outbound refresh that could not run
    in pages (`cause="replay_cap"` or `"proof_budget"`).
