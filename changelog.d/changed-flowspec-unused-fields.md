### Changed

- A FlowSpec component with `value` on type 1 or 2, or `prefix` on any other
  type, now returns `INVALID_ARGUMENT` naming the type and the field, in adds,
  deletes and export-disposition queries. Before, the field was ignored, so
  the rule could match more traffic than requested. Clients must leave the
  unused field empty and send each match as its own component, also when they
  delete a rule that an older daemon accepted.
