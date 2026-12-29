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
  - Options before a subcommand that were ignored are now rejected. Remove route
    filters such as `--prefix` before `rib add` and `rib delete`, `--family`
    before `flowspec add` and `flowspec delete` (keep it after them), and
    `--route-type`, `--neighbor` and `--rd` before `evpn` subcommands that do
    not list routes.
  - Give `--family` only once in FlowSpec received and advertised views and in
    VPN, labeled-unicast and BGP-LS listings. Using it both before and after the
    subcommand is now exit 1.
  - Use `--json` if a script reads the text of `rbgp config plan`, `apply` or
    `rollback`. The `Status:`, section and `update_group_impact` lines are gone,
    and the text names at most ten affected neighbors.
  - Config diffs, plans and reload logs now list neighbors in file order.
    `rbgp config diff --history N` prints the changes, not only section names.
  - In `rbgp neighbor ADDRESS`, `GR When Peer Restarts` replaces
    `Graceful Restart`. The JSON fields are the same.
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
  - These now fail: any panic report on the daemon's host, and a failed EVPN
    core isolation action even if doctor cannot read the daemon's config.
  - These can now fail: an unusable config history directory
    (`config_history.writable`, `config_history.disk`), and a neighbor held for
    at least two minutes after repeated crashes or by a prefix limit. A
    prefix-limit hold with an armed restart only warns.
  - These now warn: a neighbor that is down for an unknown time (it could fail
    before), and an unreadable crash directory or a missing parent of it. A
    missing crash directory under an existing parent still passes.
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
- **`rustbgpd-mcp`:** the explain tools now write communities as `65000:1` or
  `RT:65000:100`, not as numbers. If it reaches the daemon through a TLS proxy,
  check that the proxy supports TLS 1.3 with X25519MLKEM768 or P-384. A proxy
  with only TLS 1.2, or only X25519 and P-256, now refuses the connection.
- **Packages and installer.** Scripts that search Debian or RPM output for
  `rustbgpd upgraded` must now look for `rustbgpd package replaced`. Running
  services still need a restart. `install.sh --prefix` stops if it cannot check
  that the directory is empty, for example without `find`.
- **Python example client.** Install its new requirements and generate the
  client code again. It pins gRPC 1.86.1, which needs CPython 3.10 or later
  (before: 3.9).
