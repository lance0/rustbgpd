### Fixed

- The gRPC and gNMI listeners accept the `Bearer` scheme of the `authorization`
  header in any case, as RFC 9110 requires. Before, `bearer <token>`, which the
  API page showed, failed with `invalid bearer token`. The token itself must
  still match exactly.
- A plan refused as `mixed transaction families` names the neighbors in the
  change and their changed fields, and says what to do instead. The section text
  is unchanged.
- `rbgp neighbor ADDRESS` labels the two directions of graceful restart:
  `GR When Peer Restarts` replaces `Graceful Restart`, and `GR When We Restart`
  points to `rbgp prepare-restart`. After a max-prefix shutdown, the inbound
  limit rows are marked as the current count, with the count that ended the
  session beside them. JSON output is unchanged.
- `rbgp rib --prefix PREFIX advertised PEER --explain` names the
  `rbgp policy get NAME` command that lists the statements of the TOML policy
  that denied the route.
