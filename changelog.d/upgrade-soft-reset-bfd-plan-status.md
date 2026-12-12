### Upgrade notes

- Clients that treated every `SoftResetIn` failure as `INTERNAL` should accept
  `FAILED_PRECONDITION` and `DEADLINE_EXCEEDED`. The latter means the request
  timed out or lost its reply: the refresh may or may not have been sent, and
  repeating it is safe.
- A config change that adds or removes a BFD-enabled dynamic range used to
  fail `ApplyConfigTransaction` with `INVALID_ARGUMENT` (CLI exit 1). It now
  returns OK with plan status `REJECTED` (CLI exit 3), matching
  `PlanConfigTransaction`. SIGHUP still applies these ranges as before.
