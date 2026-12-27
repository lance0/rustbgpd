### Fixed

- `PolicyEvent.affected_peer_count` now counts distinct neighbors per edit.
  Reloads no longer repeat one total for every object. Peer-group edits
  include bound members updated separately and dynamic members signaled
  to reset, counting a policy update and reset of one neighbor only once.
  **Upgrade:** Automation reading policy history or live events should
  interpret zero as no affected neighbors. Do not sum these counts across
  events: one neighbor can use several changed objects.
