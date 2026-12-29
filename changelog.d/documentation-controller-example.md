### Documentation

- The [Python gRPC controller example](../examples/python-client/README.md#keep-routes-equal-to-a-desired-list)
  reconciles a desired route list with leased ownership, event watches, lost
  add or delete read-back, restart replay, lease renewal during long turns,
  per-route refusal handling and a lease-retaining default stop. The
  [GoBGP client guide](../docs/how-to/migrate-gobgp-grpc-clients.md#handle-controller-and-daemon-restarts)
  explains the same loop for other languages.
