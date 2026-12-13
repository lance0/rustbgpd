### Fixed

- Restarting `[[dynamic_neighbors]]` members with Graceful Restart negotiated now replace their Established session immediately on reconnect (RFC 4724 §4.2) while their accepting range still admits them, instead of waiting for the old session's keepalive or hold timer to expire; if the new connection fails before establishing, the member keeps its stale routes under the original restart timer without double-counting its dynamic slot or neighbor counters.
