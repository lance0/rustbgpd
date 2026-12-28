### Upgrade notes

- When you generate gRPC clients again, use the new names of two
  `SighupReloadRecord` fields: `applied_count` is now `applied_total`, and
  `unapplied_count` is now `unapplied_total`. In protobuf JSON, they are
  `appliedTotal` and `unappliedTotal`. Field numbers 8 and 11 and the types are
  the same, so clients you already built keep working. The keys of
  `rbgp --json config last-reload` do not change.
- In Java, `getAppliedTotal()` counts all applied changes. `getAppliedCount()`
  counts only the listed entries, at most 32.
- The new field `failure_detail` (16) says why the config file did not load, in
  up to 4,096 bytes. `rbgp --json config last-reload` does not include it.
- When you generate code from `rustbgpd_dialout.proto` again, the Go package is
  `gnmidialoutv1` at
  `github.com/lance0/rustbgpd/proto/rustbgpd/gnmi_dialout/v1`. Go no longer
  needs an `M` mapping. Java puts one class per file in
  `com.rustbgpd.gnmi_dialout.v1`. The gRPC service name and wire format do not
  change.
