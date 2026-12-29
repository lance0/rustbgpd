### Upgrade notes

- **CLI output changes before 1.0.** `--json-version 1` now reports
  `rbgp-json/1.9`. Check scripts that read these commands:

  | Command | Before | Now |
  |---|---|---|
  | `rib vpn`, `rib labeled`, `rib rtc`, `evpn best` with `--json` | `"page_version":{"epoch":123,...}` | `"page_version":{"epoch":"123",...}` |
  | `rib received PEER --rejected --json`; EVPN routes in `events evpn` and `events watch` with `--json` | `"communities":[4259840001]` | `"communities":["65000:1"]` |
  | `rib vpn`, `rib labeled`, `rib rtc` with `--json`, well-known community | `"65535:65281"` | `"NO_EXPORT"` |
  | `diff advertised`, `diff snapshots`, text and `--json` | `"communities":[4259840001]`, `"large_communities":[[65000,1,1]]` | `"communities":["65000:1"]`, `"large_communities":["65000:1:1"]` |
  | `events`, `events sessions`, `events policy`, `events evpn` with `--json`, no event | a line `[]` | no output; every line is one event |
  | `gshut --json` | same result for enable and `--clear` | adds `"enabled":true` or `false` |
  | `peer-group attach --json` | no group | adds `"peer_group":"NAME"` |
  | `rustbgpd --json --diff`, `rbgp config diff --json` | no TCP-AO flags | `reload_applied` adds `neighbor_tcp_ao_changed` and `dynamic_neighbor_tcp_ao_changed` |
  | `neighbor ACTION` without an address; `policy test --direction` with an unknown value | exit 1 after connecting | exit 64 before connecting |
  | `events watch` with `--backfill`, `--family` or `--prefix` that cannot match | exit 1 after connecting | exit 1 before connecting |
  | `doctor` with closed stdout, as in `doctor \| head` | exit 1, no bundle | exit 1, bundle written, path on stderr |

- **`rbgp` options and text output.**
  - Drop formerly ignored filters: `--prefix` before `rib add` or `delete`,
    `--family` before `flowspec add` or `delete` (keep it after them), and
    `--route-type`, `--neighbor` or `--rd` before non-list EVPN commands.
  - In FlowSpec received/advertised, VPN, labeled and BGP-LS listings,
    `--family` both before and after the subcommand now exits 1.
  - Use `--json` if a script reads the text of `rbgp config plan`, `apply` or
    `rollback`. The `Status:`, section and `update_group_impact` lines are gone,
    and the text names at most ten affected neighbors.
  - Diffs, plans and reload logs list peers in file order. `config diff
    --history N` prints the changes. If `rbgp reload` sent SIGHUP but lost
    the result, use the new token for `config last-reload` after rotation
    before signaling again.
  - In `rbgp neighbor ADDRESS`, `GR When Peer Restarts` replaces
    `Graceful Restart`. The JSON key is still `graceful_restart`.
  - `rbgp summary` and `rbgp rib received PEER` print a note on stderr for a
    neighbor with only rejected routes. JSON output has no such note.
  - Link-local addresses now include the interface, for example `fe80::1%eth0`:
    in `rbgp --json rib received PEER --pre-policy`, in the text of
    `rbgp events watch`, and in `rbgp diff advertised` without `--neighbor` when
    only one neighbor matches.
  - If `rbgp rib received PEER --pre-policy` fails, discard the text it printed.
    A warning on stderr now says that the list is incomplete.
  - `rbgp health` and `GetHealth.total_routes` now count the best routes of all
    families. For the old total, use `sum by (instance)
    (bgp_rib_loc_prefixes{family=~"ipv4_unicast|ipv6_unicast"})`.
- **`rbgp doctor`: review automation that uses its exit code** (2 for a failed
  check, 0 for warnings only, 1 for a command or output error).
  - Failures include panic reports, failed EVPN core isolation even without
    config access, unusable history (`config_history.writable`,
    `config_history.disk`) and holds of at least two minutes after crashes
    or prefix limits. An armed prefix restart only warns.
  - Unknown downtime, an unreadable crash directory or a missing parent now
    warn. A missing directory under an existing parent passes.
  - New checks include `config_history.current`, `config.transaction`,
    `daemon.clock`, `daemon.log_loss`, `dynamic_neighbors.limit`,
    `reflection.non_clients` and `fib.kernel_failures`, and checks for RPKI
    expiry, policy inputs, lease expiry, malformed updates and FlowSpec.
  - `config_dir.writable` warns if the daemon cannot write the directory of its
    config file, or if `rbgp config apply --confirm-id` would refuse its owner
    or mode. A directory mounted read-only passes. Mounting only the file
    read-only does not exempt the directory.
  - A policy or dataset reload in pages, or a restart hold, can cause a warning
    about a pending client after 60 seconds although work progresses.
  - Read the bundle path from `bundle` in the JSON result: its name or directory
    can differ from the default. `--output` still overwrites the named file.
  - In `sections.crashes`, match `collected:`, `detected:` or `unavailable:`
    instead of `collected (...)`. Some messages now add a command to run, and a
    saved error is labeled `last recorded error (may predate this outage)`.
  - `rbgp doctor --pre-upgrade FILE --json` now covers a period, from the new
    `observation_started_at_unix_seconds` to `observed_at_unix_seconds`. A
    config transaction can still start during or after it.
  - To find a neighbor that did not answer, use `stale`, not a zero message
    count. `rbgp summary` marks peers kept only for restart recovery as
    `retention only`, and `rbgp top` shows `Retained`.
- **`rustbgpd-mcp`.** Require TLS 1.3 with X25519MLKEM768 or P-384 on
  TLS proxies. Explain tools print `65000:1` or `RT:65000:100`, not numbers.
  `rbgp_list_rejected` returns 100 by default, up to 1,000 with `limit`;
  check `truncated_by_limit`. For unresponsive peers `rbgp_list_peers`
  returns `stale`, not `idle`. It adds description, last error, limits and
  stale routes and counts all families in `routes_advertised`.
- **Packages and installer.** Scripts that search Debian or RPM output for
  `rustbgpd upgraded` must now look for `rustbgpd package replaced`. Running
  services still need a restart. `install.sh --prefix` stops if it cannot check
  that the directory is empty, for example without `find`.
- **Python example client.** Install its new requirements and generate the
  client code again. It pins gRPC 1.86.1, which needs CPython 3.10 or later
  (before: 3.9).
- Short [soaks](../tests/soak/README.md) now exit 1 if a required memory
  slope cannot be measured. Allow the full sampling window.
