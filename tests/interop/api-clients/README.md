# Compare generated gRPC clients

Run four clients against **one disposable daemon** with an empty RIB, no
injection leases and no connected peers. Use an owner-only Unix socket with
operator access. Do not use a production socket: the clients inject routes
and leave the final set in place for inspection. Stop the daemon afterward.

The driver generates its own Python observer from this checkout. Each round
it shuffles the four clients and picks one address per client. It sends all
four commands before waiting for the round to finish. Each client toggles
leased IPv4 host routes in its own range and reports the RPC result. A seed
reproduces the sequence of requests, not the order in which the server
finishes them or the number of rounds that fit in ten minutes.

## Run on Linux

Use a fresh build directory outside the checkout. The build needs:

- `protoc` 3.21.12 with the standard protobuf includes, matching the C++
  development files and compatible with the Java runtime in `pom.xml`;
- Go 1.26 or newer with `protoc-gen-go` and `protoc-gen-go-grpc` on `PATH`;
- Node.js 24 and npm;
- JDK 21, Maven, and `protoc-gen-grpc-java` 1.86.0 on `PATH` (the Java client uses
  the Linux epoll transport in shaded Netty);
- a C++17 compiler, `pkg-config`, protobuf and gRPC++ development files,
  and `grpc_cpp_plugin`;
- Python with the pinned `grpcio` and `grpcio-tools` from `requirements.txt`
  in the active environment (`python3 -m pip install -r
  tests/interop/api-clients/requirements.txt`).

From the repository root, set `SOCKET` to the daemon's absolute socket path:

```sh
lab=tests/interop/api-clients
out=$(mktemp -d)
bash "$lab/build.sh" "$out/clients"
python3 "$lab/compare.py" "$SOCKET" "$out/clients/bin" --seed 20261227 --seconds 600
```

The driver stops on a failed or missing reply instead of treating an
ambiguous write as a refusal. After the clients exit, it compares the
acknowledged state with the live lease owners, every page of their leased
keys, locally received routes and best routes. A missing, extra, duplicate
or misattributed route fails the run. The 30-minute leases outlast the
maximum run length of 20 minutes.

This is a manual interoperability check, not a throughput measurement or a
CI job. The adapters read `add ADDRESS` or `del ADDRESS` on standard input
and flush one `OK` or `ERR CODE` line per command. They cover leased unicast
updates, not simultaneous configuration writers or route export.
