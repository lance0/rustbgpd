### Upgrade notes

- Clients that treated every `SoftResetIn` failure as `INTERNAL` should accept
  `FAILED_PRECONDITION` and `DEADLINE_EXCEEDED`; the latter means a family may
  already have been asked for.
- Config transaction plans that add or remove a BFD-enabled dynamic range are
  now rejected at plan time; apply was already refusing them. SIGHUP still
  applies these ranges as before.
