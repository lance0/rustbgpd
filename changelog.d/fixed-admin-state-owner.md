### Fixed

- Neighbor administrative state and `rbgp doctor` now use the state the daemon
  reports. Doctor trusts `admin_state` for operator, config and latch holds and
  falls back to session history only from an older daemon.
  **Operator-visible:** a dynamic peer retained disabled after a failed RIB
  retirement fence still reports `operator_disabled`, but `last_error` names
  the failed cleanup, and the CLI, API and doctor wording says an operator or
  the daemon after a failed cleanup may be the owner.
