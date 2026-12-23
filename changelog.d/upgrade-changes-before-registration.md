### Upgrade notes

- For a short time after gRPC starts to answer, configuration changes and
  neighbor actions, gNMI `Set` included, are now refused with retryable
  `UNAVAILABLE` and save nothing, until the configured neighbors are
  registered. Before, they were accepted and could miss those neighbors.
  Automation that sends changes as soon as gRPC accepts connections should
  retry `UNAVAILABLE`, or wait for `/readyz` or systemd `READY=1`.
