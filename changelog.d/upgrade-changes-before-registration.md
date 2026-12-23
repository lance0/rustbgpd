### Upgrade notes

- gRPC now serves before configured neighbors are registered and refuses
  configuration changes and neighbor actions (including gNMI `Set`) with
  retryable `UNAVAILABLE` until registration completes; nothing is saved.
  Automation that sends changes as soon as gRPC accepts connections should
  retry `UNAVAILABLE` or wait for `/readyz` or systemd `READY=1`.
