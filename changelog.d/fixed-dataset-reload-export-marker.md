### Fixed

- A dataset reload, or its rollback, no longer clears the marker for
  export-policy work a peer already owed. The dataset step re-evaluates the
  export policy installed in the RIB, but doesn't replace it. It could clear
  that marker while the RIB kept the wrong policy, so later reloads no longer
  retried the work. Unless its result is ambiguous, the step now puts each
  peer's export marker back as it was before the step. The policy restore
  after a rejected dataset step also no longer sees export markers that only
  that step set. This keeps the retry. It doesn't prevent a wrong policy in
  the RIB or repair one that is already there.
  **Operator-visible:** a dataset reload can now be rejected before it
  changes anything, with `has unsettled policy refresh work`, because real
  export work is still owed. Clearing the marker could hide that work. A
  reload that retries policy work for that peer can settle it: for example, a
  generation-route reload without a dataset change, once the peer answers.
  Then repeat the dataset reload. If the peer's session restarts first, the
  RIB can already have the right policy, but the marker and the rejection
  stay until that retry.
