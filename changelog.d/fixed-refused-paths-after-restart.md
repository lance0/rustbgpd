### Fixed

- The end of route selection after a restart no longer looks at every
  [Add-Path](../docs/reference/configuration.md) path of a refused prefix in
  one step. With 1,024 refused prefixes of 1,024 paths each, none of them
  usable, one step held up other routing work for up to 85 ms in a test, and
  now for less than 2 ms. Only v0.90.4 is affected.
