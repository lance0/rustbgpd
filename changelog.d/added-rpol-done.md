### Added

- In [`.rpol`](../docs/reference/rpol-language.md), `done` keeps staged
  changes and ends the current policy and all its callers. Later members
  of the configured chain still run and can reject the route. Use `accept`
  in a called policy to return to its caller instead.
