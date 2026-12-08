### Upgrade notes

- Automation that set and then cleared `admin_down` to acknowledge a
  max-prefix or session-crash incident must now run
  `rbgp neighbor <addr> enable` (or the equivalent gRPC enable) after the
  clear. Clearing the key alone leaves a latched peer disabled.
