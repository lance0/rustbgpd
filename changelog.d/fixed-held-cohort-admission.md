### Fixed

- During graceful-restart selection deferral, a batched export-policy change no longer assumes a reconnected peer received its group's old routes when the peer's admission proof was refused. The peer recovers against its own admitted routes instead of sending spurious withdrawals or retaining a stale advertised-route count.
