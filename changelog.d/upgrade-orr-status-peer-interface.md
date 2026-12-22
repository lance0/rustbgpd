### Upgrade notes

- The peer entries in `ListOrrStatus` (`vantages[].peers`), the `rbgp orr`
  `Peers` column and `rbgp orr --json` output now include the interface for
  link-local neighbors (`fe80::1%eth0`). Change scripts that read them as plain
  addresses.
