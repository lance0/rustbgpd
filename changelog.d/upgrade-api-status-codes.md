### Upgrade notes

- Operators matching dynamic-neighbor or policy mutation status codes should
  accept `FAILED_PRECONDITION` for refusals where the request is well formed
  but the live listener or `.rpol` namespace forbids it; those refusals used
  to report `INTERNAL` or `INVALID_ARGUMENT`.
