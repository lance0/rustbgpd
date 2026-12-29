### Upgrade notes

- Check scripts that put options before an `rbgp` subcommand. The CLI now
  rejects options that it used to ignore:
  - `rib add` and `rib delete`: remove route filters such as `--prefix`.
  - `flowspec add` and `flowspec delete`: keep `--family` after the
    subcommand and remove any copy before it.
  - `evpn` subcommands that do not list routes: remove `--route-type`,
    `--neighbor` and `--rd`. Use the subcommand's own options.
- Give `--family` only once in FlowSpec received and advertised views and in
  VPN, labeled-unicast and BGP-LS listings. If it is both before and after the
  subcommand, `rbgp` exits 1 before it connects. Parser errors still exit 64.
- Use `--json` if a script reads the text of `rbgp config plan`, `apply` or
  `rollback`. The `Status:`, section and `update_group_impact` lines are gone.
  The text names at most ten neighbors whose outgoing routes are computed
  again. JSON lists all of them.
- Configuration diffs, plans and reload logs now list neighbors in file order.
  Added and changed neighbors follow the new file, removed ones the old file.
- `rbgp config diff --history N` prints the changes, not only section names. If
  a history entry holds an invalid setting, the rollback error names it instead
  of reporting a missing or changed external file.
- In `rbgp neighbor ADDRESS`, `GR When Peer Restarts` replaces
  `Graceful Restart`, and `GR When We Restart` points to
  `rbgp prepare-restart`. After a prefix-limit shutdown, the output shows the
  current count and the count that ended the session. These text changes
  do not change the corresponding JSON fields.
- If a neighbor has rejected routes but no accepted ones, `rbgp summary` and
  `rbgp rib received PEER` print the rejected count on stderr and point to
  `rbgp rib received PEER --rejected`. `rbgp summary` names at most five such
  neighbors. JSON output has no such note.
- The daemon log no longer suggests adding a neighbor when the BGP connection
  comes from the daemon's own host, for example from `rbgp doctor`. These
  connections still count in `bgp_inbound_connections_dropped_total`.
