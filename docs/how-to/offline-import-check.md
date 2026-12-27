# Check a config against recorded routes

> **Document class: CURRENT.**

See which routes of a member your rustbgpd config would accept, and why it
rejects the others, before any member connects to it.

Your present route server records the BGP messages it receives from one member.
`rustbgpd --check-mrt` runs that recording through the same import checks and
import policy the daemon uses, and prints the result. It starts no session,
opens no socket and changes nothing.

> **Accepted does not mean announced.** The check covers import only. It says
> nothing about best-path selection, export policy or what other members would
> receive. See [What it does not check](#what-it-does-not-check).

## Before you start

- Write the neighbor entry for the member, with its import policy, and run
  `rustbgpd --check` on the config.
- Start with one member, preferably a small one. Asking for a full table again
  is work for the member's router and for your route server.
- The recording holds the member's routes and addresses. Treat it as private.

## 1. Record one member with BIRD

These steps were run with BIRD 2.19.3 and 3.3.3.

Add the file to the BIRD config and apply it. The directory must be writable by
the user BIRD runs as. If BIRD cannot open the file, it refuses the whole new
config and keeps the old one. Sessions stay up.

```bird
mrtdump "/var/lib/bird/check.mrt";
```

```bash
birdc configure
```

Record the member, here the protocol `member1`, and ask it to send its routes
again:

```bash
birdc 'mrtdump member1 { states, messages }'
birdc 'reload in member1'          # BIRD 2
birdc 'reload bgp in member1'      # BIRD 3
```

Wait until the file stops growing, then stop:

```bash
birdc 'mrtdump member1 off'
```

`states` records when the session goes down, so that routes from an ended
session are not counted.

In two cases the member does not send its routes again, and the file stays
empty or almost empty:

- The member does not support route refresh. `birdc` then answers
  `reload failed` (BIRD 2) or `not reloading` (BIRD 3).
- BIRD 2 has `import table on` for this member. It replays its own copy instead
  of asking the member.

Then the only way is `birdc 'restart member1'`, which drops the session. Do that
in a maintenance window.

Remove the `mrtdump` line and run `birdc configure` when you are done.

### Other daemons

**OpenBGPD: not tested.** Its manual describes `dump updates in "/path/file"`
in the config, and `bgpctl neighbor PEER refresh` to ask the member again. No
OpenBGPD recording has been checked with this command.

**FRR: not tested.** Its manual describes `dump bgp updates /path/file` and
`clear bgp PEER soft in`. With `soft-reconfiguration inbound`, FRR replays its
stored routes, so nothing is recorded.

Any MRT file with `BGP4MP` or `BGP4MP_ET` message records should be readable,
plain or gzip-compressed. A table dump (`TABLE_DUMP_V2`) is not: it holds no
messages.

## 2. Run the check

```bash
rustbgpd --check-mrt check.mrt config.toml
```

```text
34 records read, 8 not relevant

10.0.0.2: 2 accepted, 7 rejected, from 22 UPDATEs
        1  as_path_loop                                 198.51.102.0/24
        2  next_hop_ownership foreign_next_hop          198.51.103.0/24, 2001:db8:100::/48
        1  next_hop_ownership unverified_link_local_companion 2001:db8:101::/48
        1  policy_reject member-import                  198.51.101.0/24
        2  treat_as_withdraw                            198.51.104.0/24, 198.51.105.0/24

Recorded peers without an evaluable address match (not evaluated):
  10.0.0.4 AS65004: 2 UPDATEs
  10.0.0.5 AS65005: 2 UPDATEs

Assumed:
  - Each member offers the capabilities and role that its neighbor entry offers.
  - The file cannot prove that it holds every route: record a full refresh of each member.
  - Counts are the state at the end of the file: a later UPDATE for the same prefix and path ID replaces an earlier one, and a session end removes that member's routes.

Not checked: RPKI and ASPA state, prefix limits, families other than IPv4 and IPv6 unicast, neighbors in dynamic ranges, best-path selection and export policy. Accepted does not mean announced to anyone.
```

Add `--json` after the recording path for one JSON document with the same
content: `rustbgpd --check-mrt check.mrt --json config.toml`.

## 3. Read the result

The numbers are the member's routes at the end of the recording. A later UPDATE
for the same prefix replaces the earlier one, and a withdrawn route is not
counted. When the member marks the begin and end of its refresh (RFC 7313),
routes it did not repeat are removed too. If such a refresh removes routes and
the file has neither the member's OPEN nor an earlier End-of-RIB, the result is
`partial`, because a session ignores a refresh before End-of-RIB from a member
with graceful restart. With Add-Path, each path of a prefix counts.

Each line below a neighbor is one reason: how many routes, the reason, its
detail (for a policy, the name of the policy and term) and up to five prefixes.
They are the reasons `rbgp rib received MEMBER --rejected` shows on a running
daemon.

Then compare two numbers with your present route server, because the file cannot
prove that it holds everything the member announces:

- Accepted plus rejected should match the number of routes it receives from the
  member, including the ones it filters.
- A rejected route that it accepts today is the difference to look at first.

A neighbor's state tells you how far to trust its numbers. The JSON calls it
`status`:

| Status | In the text | Meaning |
|---|---|---|
| `evaluated` | the counts | Every route of every recorded UPDATE was accepted, rejected or withdrawn, and nothing in this entry needs information the file lacks. |
| `partial` | `PARTIAL, see notes` | The counts are real, but something could change them. The notes say what: for example, the policy uses RPKI state, a prefix limit is set, the session ended during the recording, a refresh did not finish, or the member sends a family the entry does not configure. |
| `not_evaluated` | `NOT EVALUATED` | There is no result for this neighbor. For example, the recorded AS number is not the configured one, so the session would never come up. |
| `no_updates` | `no UPDATE recorded` | The file has nothing from this neighbor. |

`partial` is normal for many route-server configs, because most use RPKI. It is
not an error. Read the notes and decide whether they matter for your question.

A note that an UPDATE **would reset the session** needs action before you
migrate: the member sends something rustbgpd answers with a session reset.

The final list shows recorded peers that the check could not match to an
evaluable address. A configured link-local neighbor can appear here: the
recording does not give its interface.

## What it does not check

- **RPKI and ASPA.** No validation data is loaded. Every route counts as RPKI
  `not_found` and every path as ASPA `unknown`, so routes the daemon would
  reject as invalid count as accepted.
- **Prefix limits.** They are not applied. Compare the counts with your limits.
- **Neighbors in dynamic ranges.** Only `[[neighbors]]` entries with an address
  are checked. A recorded peer inside a `[[dynamic_neighbors]]` range is listed,
  not checked. Neighbors on a link-local address or known only by their
  interface are not checked either.
- **Other address families.** Only IPv4 and IPv6 unicast are checked.
- **Time.** Messages count in their recorded order, not by their timestamps, and
  no timeout applies. For example, a running daemon gives up on a refresh whose
  end marker is missing after five minutes and removes the routes it did not
  repeat. The check keeps them and says `partial`.
- **Everything after import.** Best-path selection, export policy, next-hop
  reachability and what other members receive. Use a shadow trial for that:
  [Compare advertised routes](ribdiff.md).

The check assumes that the member offers the capabilities and the BGP role your
neighbor entry offers. A member that refuses one of them can end up with a
different session.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The file was read to the end and at least one UPDATE matched an evaluable neighbor address. Rejected routes and `partial` do not change this. |
| 1 | The config was rejected. |
| 2 | Wrong arguments, a damaged or unreadable file, too many routes, or no UPDATE with an evaluable address match. |

A damaged or cut-off file gives no report, only an error with the record number.
Do not copy the file while BIRD is still writing to it.

One run holds at most 2,000,000 routes; past that it stops with an error. Record
fewer neighbors, or a shorter time, per file. Memory grows with the routes:
about 130 bytes
for an accepted route and 620 for a rejected one, or 1.2 GiB for 2,000,000
rejected routes.

The command, its output and the JSON (`rustbgpd-check-mrt/1`) are outside the
[v1 inventory](../reference/stability.md) and may change.
