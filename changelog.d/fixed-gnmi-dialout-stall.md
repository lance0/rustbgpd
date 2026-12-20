### Fixed

- A gNMI dial-out target now bounds Publish establishment, enables HTTP/2
  keepalive, and reconnects when queued subscription data makes no outbound
  progress, instead of staying stuck on a stalled or zero-window collector.
