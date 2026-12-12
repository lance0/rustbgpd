### Fixed

- A dataset reload no longer stays rejected with `has unsettled policy refresh
  work (export)` after the RIB did not confirm a peer's export policy change.
  The daemon first finishes that change, within one two-minute limit for all
  peers, and then applies the new data. It still rejects the reload, with no
  effect, if the change cannot be finished; repeating the reload continues
  with the remaining peers. A peer that is down no longer blocks the reload.
  If a peer's session did not confirm the change, the reload stays rejected
  until a reload without dataset changes, or another policy change, reaches
  that session.
