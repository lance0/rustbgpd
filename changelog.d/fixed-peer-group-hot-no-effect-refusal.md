### Fixed

- A `SetPeerGroup` edit applied to members in place no longer fences runtime
  recovery, which ends in exit 70, when a member refuses the change before it
  takes effect. A refusal by the first member returns `FAILED_PRECONDITION`
  with no effect; a refusal by a later member, after every earlier member was
  restored, returns `FAILED_PRECONDITION` with the
  [fully-compensated marker](../docs/reference/api.md#error-taxonomy). Only a
  failed restore, or a member failure that may have partly applied, still
  fences.
