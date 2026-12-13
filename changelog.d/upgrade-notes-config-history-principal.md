### Upgrade notes

- `rbgp config history` and `ListConfigHistory` now show the authenticated
  transaction principal to readers with `sensitive_read` access. Older rows
  show `unknown` (JSON `null`); local and automatic changes show
  `none (local or automatic)` (JSON `""`).
  **Downgrade to v0.87:** new v4 payload and v5 metadata rows appear as
  unreadable and keep their slots. The daemon still runs, but skips history
  recording and pruning while any such row remains. To resume recording,
  stop the daemon and move those rows out of `config-history/` into private
  storage. Do not mix the two histories later: sequence numbers can overlap.
