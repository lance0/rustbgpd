### Documentation

- The live comparison guide and `rbgp diff advertised --help` include the
  local ASN lookup in the deadline. The guide distinguishes snapshot and
  live input limits, explains which attributes change on export, and keeps
  a refused family comparison from being reported as ordinary differences.
  `rbgp diff snapshot from-bgp --help` lists its exit codes.
