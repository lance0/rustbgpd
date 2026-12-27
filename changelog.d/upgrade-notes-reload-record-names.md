### Upgrade notes

- Two fields of the gRPC message `SighupReloadRecord` have new names, because
  Java generated confusing accessors for the old ones: `applied_count` is now
  `applied_total`, and `unapplied_count` is now `unapplied_total`. Use the new
  names when you generate stubs again, and in JSON for `grpcurl` and similar
  tools. The field numbers and types are the same, so the bytes on the wire do
  not change and clients built from the old file keep working. The keys of
  `rbgp --json config last-reload` do not change.
- `rustbgpd_dialout.proto` now sets `go_package`, `java_package` and
  `java_multiple_files`, like `rustbgpd.proto`. Go generation needs no `M`
  mapping for it. Java classes generated again move to the package
  `com.rustbgpd.gnmi_dialout.v1`, one file per class. The bytes on the wire and
  the gRPC service name do not change.
