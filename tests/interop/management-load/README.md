# Management clients during route delivery

Run from the repository root on Linux with Docker and `uv`. Use a new output directory.

```sh
cargo build --locked --profile ci -p rustbgpd -p rustbgpctl -p rustbgpd-mcp -p birdwatcher-adapter
bash tests/interop/management-load/run.sh results
```

For a smoke run, append `--routes 2000 --seconds 15 --repeat 1 --stages all`.
The runner uses one network-isolated container with 16 CPUs and 24 GiB of memory.
It generates the Python stubs inside the container. Keep the output private.
Each stage saves the daemon configuration, a temporary authentication token, logs and `result.json`.

The default runs `control`, `watch`, `read`, `monitor`, `adapters`, `write`,
`boundary` and `all` twice. Each starts a fresh daemon. The control keeps the
same readiness probes, reload and BGP schedule. A speaker sends 200,000 IPv4
routes to a route server with 40 members. Two other peers exchange VPNv4 and
EVPN through the same daemon. After convergence, the speaker adds ten routes
per second for a minute. One member disconnects for a second and returns.
SIGHUP changes an export deny term outside the announced space once per minute.
The seed controls client choices, not scheduling.

- `watch`: 30 fast streams, 12 slow, 12 unread and six in a process that exits without closing them. Compare fast streams with retained route history and the sent changes.
- `read`: walk route pages, read other families and rejections, explain a shared prefix and compare policies. Discard invalidated walks.
- `monitor`: three doctor clients and three metrics scrapers, one slow.
- `adapters`: gNMI SAMPLE and ON_CHANGE, MCP over stdio and the Birdwatcher HTTP adapter.
- `write`: 20 clients share the daemon. Compare accepted path and FlowSpec changes with the receiving members after the clients leave. Check neighbor descriptions and confirmed transactions separately. If both apply replies are lost, identify the pending commit by ID before confirming it. Never treat a client deadline as a rollback.
- `boundary`: two incomplete HTTP/2 handshakes, an invalid bearer token, an oversized unary call and seeded cancellations of reads.

`delivery` and each `calls` entry give count, median, p99 and maximum in
milliseconds. A separate process timestamps the source socket write and the
observer's complete UPDATE, including loopback and scheduling time. This is
not an internal RIB timer. `margin` is the smallest remaining negotiated hold
time in seconds at a receiver. `reload_ms` uses the daemon's SIGHUP records.
`resources` gives daemon RSS in KiB, threads and open descriptors at convergence,
at their sampled peaks and five seconds after the management tasks finish.
`load` gives the host's one-minute load average at both ends. Compare each
round with its own control. Two runs show spread, not a capacity guarantee.
