### Upgrade notes

- Two fields of the gRPC API have new names, because the old ones did not
  compile in generated C++, C# or Java clients:
  `PeerGroupDefinition.has_md5_password` is now `md5_password_set`, and
  `BgpLsRouteEntry.descriptor` is now `raw_descriptor`. Use the new names when
  you generate stubs again, and in JSON for `grpcurl` and similar tools. The
  field numbers are the same, so clients built from the old file keep working.
  The keys of `rbgp --json` do not change.
