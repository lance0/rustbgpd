### Fixed

- Sessions using [local RPKI re-evaluation](../docs/reference/configuration.md#local-re-evaluation-rfc-9324)
  no longer walk every retained route at the start and end of an enhanced
  route refresh. Expired routes free their reject slots immediately. The
  session reclaims their memory in batches. Prefix-limit accounting still
  scans routes at both ends of the refresh.
