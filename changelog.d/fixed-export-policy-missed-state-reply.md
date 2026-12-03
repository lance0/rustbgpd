### Fixed

- A missed session-state reply during an export-policy change could leave
  a registered peer advertising under the previous policy after the daemon
  reported success. The daemon now asks the RIB to replace that peer's
  export policy. Retrying an unchanged honor setting can finish once the
  RIB confirms the replacement, without waiting for another state reply.
  A missing RIB entry does not clear a peer's outstanding export retry.
