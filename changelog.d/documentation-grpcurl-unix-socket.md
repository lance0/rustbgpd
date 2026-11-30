### Documentation

- The Unix socket example in the [gRPC API reference](../docs/reference/api.md)
  now puts every grpcurl flag before the address and uses a `unix://` address.
  The old example failed with "Too many arguments", and grpcurl 1.9.2 and
  1.9.3 ignore `-unix` when dialing.
