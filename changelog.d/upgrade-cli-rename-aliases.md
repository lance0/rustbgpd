### Upgrade notes

- Scripts that call `rbgp` with a removed spelling now fail with exit 64.
  Rename it; values and behavior are unchanged:

  | Removed | Use |
  | --- | --- |
  | `events [watch\|sessions\|policy\|evpn] --address ADDR` | `--neighbor ADDR` |
  | `--page-size N` | `--limit N` |
  | `neighbor ADDR softreset` | `neighbor ADDR refresh-in` |
  | `rib add PREFIX --nexthop IP` | `rib add PREFIX --next-hop IP` |
