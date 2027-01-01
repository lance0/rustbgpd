# Unicast delays on a VPN reflector, January 2027

[Size a host](../../../how-to/size-a-host.md) uses the longer wait across the two VPN families for each operation, rounded to the nearest millisecond.

On January 1, 2027, we ran an instrumented release build at `4f466fe12221660252a8d9bac076c267df6721d4` with eight workers on a shared Linux host. Each row is one run over loopback TCP. The reflector had one sender, four clients and one path per route. VPN routes used 50 route distinguishers and one common route target. Each client negotiated only the family in its row.

A separate IPv4 unicast sender changed the MED on one /24. It waited for a separate receiver to see the matching update, then waited 5 ms before sending the next change. Each cell shows the longest time from send to receipt for probes sent during the operation, in milliseconds. This is neither the time to transfer the table nor an upper bound.

The fourth client joined after the first three had the table. We then paused reads on that client, replaced the community on every route and resumed reads after the other three clients had the new routes and the reflector had deferred delivery. The export change added a community to every route for the fourth client alone.

| Family | Routes | Join (ms) | Pause through catch-up (ms) | Export change (ms) |
|---|---:|---:|---:|---:|
| VPNv4 | 50000 | 23.241 | 27.631 | 118.035 |
| VPNv4 | 200000 | 143.661 | 135.003 | 826.127 |
| VPNv4 | 500000 | 421.661 | 389.708 | 2598.138 |
| VPNv6 | 50000 | 34.293 | 25.523 | 136.280 |
| VPNv6 | 200000 | 152.288 | 143.907 | 763.752 |
| VPNv6 | 500000 | 441.285 | 431.782 | 2804.622 |
| IPv4 labeled unicast | 200000 | 228.452 | 36.863 | Not tested |
| IPv6 labeled unicast | 200000 | 247.938 | 38.038 | Not tested |
