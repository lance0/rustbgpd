### Fixed

- A client that joins a published update group now gets the rest of its
  table and its End-of-RIB while routes keep changing. When many clients
  joined together, steady changes could fill every page they were sent, so
  that none got an End-of-RIB before the changes slowed: with 24 clients at
  60,000 changes per second, for example. A client held back in this way now
  gets a turn of up to eight pages before the next change is read. After 64
  pages in turns that did not finish, it takes the one-turn resync, counted as
  `lag` in `bgp_rib_paced_fallback_total`. See the
  [RIB lifecycle reference](../docs/reference/rib-lifecycle.md).
