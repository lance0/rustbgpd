### Fixed

- `rs-config-render` accepts canonical decimal patch releases of IXP Manager
  7.4 and 7.5 beyond 65,535, such as `7.5.65536`, while still refusing leading
  zeros, signs, prereleases, other minor releases, and patch numbers above
  18446744073709551615. The bounded version keeps the render receipt and
  lifecycle journal well inside their byte limits.
- The IXP Manager lifecycle help and operator docs now name both supported
  minor releases. A refused configuration whose release callback fails exits
  6 and retains the journal and fence for `resume`, instead of being described
  as always exiting 2 without a fence.
