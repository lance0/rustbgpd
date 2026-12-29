### Fixed

- `rs-config-render prune` refuses to remove generations if the current
  generation fails verification or the lifecycle journal is unreadable,
  unsupported, not private, or belongs to another host or router.
  `status` reports a damaged current generation's cause once.
