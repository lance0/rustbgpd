### Upgrade notes

- Give every `[peer_groups]` and `[policy.neighbor_sets]` entry a nonblank
  name and update its references before upgrading. Empty and whitespace-only
  names now fail validation, as they already do on the management API.
