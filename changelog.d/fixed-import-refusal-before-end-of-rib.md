### Fixed

- A new import policy that is refused only because a neighbor has not sent its
  End-of-RIB after a graceful restart now says so: wait for the neighbor's
  End-of-RIB and try again. Before, the message said to disable the neighbor,
  which withdraws its routes. This concerns neighbors without Route Refresh
  that keep their routes under
  [`retain_pre_policy`](../docs/reference/configuration.md#keep-pre-policy-routes-retain_pre_policy).
