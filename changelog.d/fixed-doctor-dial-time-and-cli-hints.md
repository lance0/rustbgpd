### Fixed

- `rbgp doctor` measures how long a neighbor has been trying to connect from
  the first attempt. Each retry in Connect or Active restarted the time before,
  so a neighbor that never connected looked freshly changed and only warned.
- `rbgp doctor` names a second kernel counter for TCP MD5 problems, the source
  of the RPKI expiry in use, and the UTC deadline of a pending confirmed change.
- `rbgp neighbor PEER` marks `Prefixes Sent` as unicast only when the neighbor
  has other families, and shows how many received prefixes belong to them.
- While a confirmed change waits, `rbgp config status` in text mode prints
  the confirm and abort commands on stderr. A typo such as `rbgp policy show`
  no longer gets the tip meant for `rbgp show`. Withdrawals in `rbgp events`
  no longer end in an empty `from`.
