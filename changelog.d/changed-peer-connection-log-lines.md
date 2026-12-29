### Changed

- A peer's admission, collision promotion and state-query timeout lines now
  follow the same limit as its other connection lines: more than ten
  connections from one peer in ten seconds log at DEBUG after one WARN, and a
  line reports the suppressed count when the interval ends. Refusals before
  admission, such as the TCP-AO generation fence and a failed GTSM retry,
  spend the same allowance.
