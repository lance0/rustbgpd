### Fixed

- Routed `EventService.WatchEvents` session and policy subscription admission
  through the peer manager's operator-read lane (`SubscribeSessionEvents` and
  `SubscribePolicyEvents`) instead of the ordinary command queue, preventing
  2 s `DEADLINE_EXCEEDED` admission failures while a long reload or policy step
  occupies the ordinary lane.
