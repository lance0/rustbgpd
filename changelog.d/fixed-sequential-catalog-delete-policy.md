### Fixed

- A sequential reload that changes a neighbor's policy and removes an unused
  policy or neighbor set no longer restores the neighbor's old policy. Policy,
  neighbor-set and peer-group deletions check the attachments already applied
  by that reload.
