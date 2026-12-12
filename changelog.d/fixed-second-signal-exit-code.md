### Fixed

- An idle daemon that received a second SIGINT or SIGTERM right after the
  first could exit 1 instead of 0, which `Restart=on-failure` units treat as a
  failure and restart. A second signal that skips the wait for the dampening
  capacity adapter is now logged as a skipped wait and no longer fails the exit.
