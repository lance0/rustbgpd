### Added

- `rs-config-render` warns when a client can send blackhole requests but has no
  registered prefix in its session's family, because the rendered server then
  rejects all of them. See
  [Blackhole requests](../tools/rs-config-render/README.md#blackhole-requests).
