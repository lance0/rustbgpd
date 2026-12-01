### Fixed

- A batched unicast policy reload now clears a neighbor's earlier export
  refusal when the batch reserves an announcement for that route. This keeps
  its advertised-route count and subsequent withdrawals consistent.
