### Fixed

- After a slow receiver starts reading again, the RIB sends outstanding
  FlowSpec changes in batches of at most 1,024 rules against the receiver's
  outbound credit. Previously it could queue the whole difference at once
  on top of that credit.
