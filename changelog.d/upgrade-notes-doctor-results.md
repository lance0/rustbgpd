### Upgrade notes

- Check scripts that act on the exit code of `rbgp doctor`. It now exits
  with 2 for any detected panic report, even one that cannot go in the
  bundle, and for a failed EVPN core isolation action even when the
  effective config is unavailable. A peer whose time in its state is
  unknown now warns (exit 0) instead of failing on the age of an unrelated
  event.
- Treat `pre_upgrade` in `rbgp doctor --json` as a period of time.
  `observation_started_at_unix_seconds` is new, and
  `observed_at_unix_seconds` now marks the end of the checks.
- Use `stale`, not a zero message count, to detect a neighbor that did not
  answer. Stale rows now keep their lifetime message totals. The TUI shows
  `Retained` for a peer kept only for restart recovery.
- Pass the address family once to `rbgp` VPN, labeled unicast and BGP-LS
  listings. A second selector, even an identical one, now exits with 1.
