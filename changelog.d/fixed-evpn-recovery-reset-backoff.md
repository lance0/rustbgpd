### Fixed

- Keep and escalate the NOTIFICATION reconnect backoff streak across automated EVPN recovery resets (`recovery_provenance_exhausted`), matching locally sent Cease/8 teardowns, while leaving operator `rbgp neighbor reset` streak clearing, wire NOTIFICATION subcodes, and graceful-restart route purging unchanged.
