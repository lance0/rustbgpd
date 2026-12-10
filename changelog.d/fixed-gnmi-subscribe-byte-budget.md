### Fixed

- Bounded per-stream queued output on gNMI `Subscribe` (`POLL`, `STREAM SAMPLE`,
  and `STREAM ON_CHANGE` heartbeats, including dial-out) to 1 MiB of encoded
  protobuf bytes in addition to the 16-message channel depth. A single wide
  snapshot is still admitted when the queue is empty, while stalled readers
  pause further renders before allocating until they drain below budget,
  coalescing missed periodic ticks into one fresh render on recovery instead of
  pinning up to 17 rendered snapshots per stream.
