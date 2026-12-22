### Fixed

- `rbgp policy test` now counts a route as modified only when its policy
  changes an attribute or the next hop, and lists only those differences.
  Writes that leave the effective value unchanged no longer show samples
  such as `med 5 -> 5` or displace real changes from `--show-changes`.
- The policy reference and lexer documentation now describe that IPv6
  literals accept both compressed and full eight-group forms.
