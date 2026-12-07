### Fixed

- A `SetPeerGroup` edit applied to members in place no longer fences runtime
  recovery, which ends in exit 70, when a member refuses the change before it
  takes effect. A refusal by the first member returns `FAILED_PRECONDITION`
  with no effect; a refusal by a later member, after every earlier member was
  restored, returns `FAILED_PRECONDITION` with the
  [fully-compensated marker](../docs/reference/api.md#error-taxonomy). Only a
  failed restore, or a member failure that may have partly applied, still
  fences.
- A rolled-back in-place `SetPeerGroup` edit or reload now puts back a restored
  member's max-prefix restart countdown with its original deadline. Before, a
  rolled-back edit that removed `max_prefix_restart_seconds` left a latched
  member with no automatic restart, and one that changed the duration
  restarted the countdown from the rollback.
