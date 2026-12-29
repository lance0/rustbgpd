### Fixed

- `GetPolicyStats` export rows and `ComparePolicy` pre-policy import samples
  now report the neighbor endpoint captured when the roster or page was read,
  so a rebind before response conversion cannot relabel them under the new
  address or interface.
