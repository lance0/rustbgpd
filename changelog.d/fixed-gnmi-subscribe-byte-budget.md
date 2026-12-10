### Fixed

- Bounded per-stream queued output on gNMI `Subscribe` (`POLL`, `STREAM SAMPLE`,
  and `STREAM ON_CHANGE` heartbeats, including dial-out) by pausing renders
  once queued output reaches 1 MiB of encoded protobuf bytes or fills the
  16-message channel. A render starts while queued bytes are below 1 MiB and
  the channel has space (bounding queued output to just under 1 MiB plus one
  full render), and missed periodic ticks coalesce into one fresh render on
  recovery instead of pinning up to 17 rendered snapshots per stalled stream.
