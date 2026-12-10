### Fixed

- A BFD Down that stops BGP in Idle, Connect or Active now withdraws routes retained from the previous session under Graceful Restart or Long-Lived Graceful Restart. Previously those routes could remain selected until the stale timer expired.
