### Documentation

- The [API reference](../docs/reference/api.md#leased-injection) and the field
  comments name the replies that report a lease owner: `ListReceivedRoutes`,
  `ListBestRoutes` and `ListFlowSpecRoutes` for local rules. In other replies,
  such as `ExplainBestPath`, an empty `injection_owner` does not mean that the
  route is not leased.
