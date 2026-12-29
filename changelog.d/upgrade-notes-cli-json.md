### Upgrade notes

- **CLI output changes before 1.0.** Check scripts that read these commands. The
  document version of `--json-version 1` is now `rbgp-json/1.9`.

  | Command | Before | Now |
  |---|---|---|
  | `rib vpn`, `rib labeled`, `rib rtc` and `evpn best` with `--json` | `"page_version":{"epoch":123,...}` | `"page_version":{"epoch":"123",...}`, as in the EVPN peer views |
  | `rib received PEER --rejected --json` | `"communities":[4259840001]` | `"communities":["65000:1"]`, as in the route views |
  | `rib vpn`, `rib labeled` and `rib rtc` with `--json`, well-known community | `"65535:65281"` | `"NO_EXPORT"`, as in the route views |
  | EVPN routes in `events evpn` and `events watch` with `--json` | `"communities":[4259840001]` | `"communities":["65000:1"]` |
  | `diff advertised` and `diff snapshots`, text and `--json` | `"communities":[4259840001]`, `"large_communities":[[65000,1,1]]` | `"communities":["65000:1"]`, `"large_communities":["65000:1:1"]` |
  | `events`, `events sessions`, `events policy` and `events evpn` with `--json`, no event | a line `[]` | no output; every line is one event object |
  | `gshut --json` | the same result for enable and `--clear` | adds `"enabled":true` or `false` |
  | `peer-group attach --json` | result without the group | adds `"peer_group":"NAME"` |
  | `rustbgpd --json --diff` and `rbgp config diff --json` | no TCP-AO rotation flags under `reload_applied` | adds `neighbor_tcp_ao_changed` and `dynamic_neighbor_tcp_ao_changed` when the preview lists reload changes |
  | `neighbor ACTION` without an address | exit 1 after connecting | exit 64 before connecting |
  | `policy test --direction` with an unknown value | exit 1 after connecting | exit 64 before connecting |
  | `events watch` with `--backfill`, `--family` or `--prefix` that cannot match | exit 1 after connecting | exit 1 before connecting |
  | `doctor` with a closed stdout, as in `doctor \| head` | exit 1, no bundle | exit 1, bundle written and its path on stderr |

- The explain tools of `rustbgpd-mcp` write communities as `rbgp` does:
  `communities_add = [65000:1]` instead of `communities_add = [4259840001]`, and
  extended communities such as `RT:65000:100`.
- An unknown outcome of `rbgp shutdown` now points to the daemon log or service
  status instead of `rbgp health`.
