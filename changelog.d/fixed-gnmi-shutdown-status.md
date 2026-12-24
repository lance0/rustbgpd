### Fixed

- A gNMI `Subscribe` stream that ends because its gRPC listener stops or
  restarts now always ends with `UNAVAILABLE`. If the stop signal arrived at a
  certain moment, the client saw a normal end of stream instead.
