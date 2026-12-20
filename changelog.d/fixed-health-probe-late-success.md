### Fixed

- `/readyz` and `GetHealth` no longer report success if shutdown starts or
  the recovery fence activates while they wait for replies. `GetHealth` now
  names the actor whose reply it first saw after the 200 ms deadline.
