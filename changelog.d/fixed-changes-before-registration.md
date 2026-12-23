### Fixed

- A configuration change sent over gRPC while the daemon starts is no longer
  accepted and saved without reaching the configured neighbors. gRPC serves
  shortly before those neighbors are registered, and a `SetPeerGroup` in
  between left them on the older settings, even when it was repeated. RPCs that
  change the saved configuration or act on neighbors, gNMI `Set` included, now
  return retryable `UNAVAILABLE` until registration is complete and save
  nothing. Route injection, EVPN runtime RPCs and `Shutdown` stay available.
  Automation that sends changes as soon as gRPC accepts connections should
  retry `UNAVAILABLE`, or wait for `/readyz` or systemd `READY=1`.
