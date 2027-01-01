### Changed

- A FlowSpec component with `value` on type 1 or 2, or `prefix` on any other
  type, now returns `INVALID_ARGUMENT` naming the type and the field, in adds,
  deletes and export-disposition queries. Before, the field was ignored, so
  the rule could match more traffic than requested. Clients must leave the
  unused field empty and, in new rules, send each match as its own component.
  To delete a rule that was accepted without the ignored match, only empty the
  unused field. A further component names another rule: the delete returns
  `NOT_FOUND`, or `NOT_PRESENT` with `allow_missing`, and the old rule stays.
