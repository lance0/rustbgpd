### Fixed

- A client that joins a published update group gets the rest of its table and
  its End-of-RIB sooner while routes keep changing. When many clients joined
  together, steady changes could fill every page they were sent, so that none
  got an End-of-RIB before the changes slowed. A client held back in this way
  now gets a turn of up to eight pages before the next change is read. After 64
  pages in turns that did not finish, it takes the one-turn resync, counted as
  `lag` in `bgp_rib_paced_fallback_total`. Many clients under constant change
  can still wait long; see the
  [known issues](../docs/reference/known-issues.md).
