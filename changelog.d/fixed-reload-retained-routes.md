### Fixed

- Reloading a session-reset setting or changing the import chain of a disconnected neighbor withdraws the routes still held for its previous session under Graceful Restart or LLGR. An unchanged reload leaves retention in place. A reload while the neighbor is Established keeps the routes its own graceful stop retains; reloading again before it reconnects withdraws them.
