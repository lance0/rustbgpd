// Read-only rustbgpd.v1 client: paged neighbors, filtered best-route paging,
// explanation of the first match, and metrics over a Unix socket.
// Generated stubs are not committed; see README.md for the exact command.
import { create } from "@bufbuild/protobuf";
import { createClient } from "@connectrpc/connect";
import { createGrpcTransport } from "@connectrpc/connect-node";
import { Buffer } from "node:buffer";
import { isIP } from "node:net";
import process from "node:process";
import {
  ControlService, ExplainBestPathRequestSchema, ListNeighborsRequestSchema,
  ListRoutesRequestSchema, MetricsRequestSchema, NeighborService, RibService,
  type Route,
} from "./gen/rustbgpd_pb.js";

function usage(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

type Args = { socket: string; filter: string; filterPrefix: string; prefixLength: number };

function parseArgs(argv: string[]): Args {
  let socket = "";
  let filter = "198.51.100.0/24";
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!value) usage("usage: main.ts --socket PATH [--filter PREFIX/LENGTH]");
    if (key === "--socket") socket = value;
    else if (key === "--filter") filter = value;
    else usage(`unknown option: ${key}`);
  }
  if (!socket) usage("error: --socket is required");
  const match = /^([^/]+)\/(\d+)$/.exec(filter);
  if (!match) usage("error: --filter must be PREFIX/LENGTH, for example 198.51.100.0/24");
  const family = isIP(match[1]);
  const prefixLength = Number(match[2]);
  if (family === 0 || !Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > (family === 6 ? 128 : 32)) {
    usage("error: --filter address or prefix length is not valid for its family");
  }
  return { socket, filter, filterPrefix: match[1], prefixLength };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const transport = createGrpcTransport({
    baseUrl: "http://localhost",
    nodeOptions: { path: args.socket },
    pingIntervalMs: 30_000,
    pingTimeoutMs: 20_000,
    pingIdleConnection: true,
  });
  const call = { timeoutMs: 5_000 };
  const neighbors = createClient(NeighborService, transport);
  const rib = createClient(RibService, transport);
  const control = createClient(ControlService, transport);

  // 1. List neighbors, one row per page.
  let token = "";
  let pages = 0;
  let rows = 0;
  for (;;) {
    const resp = await neighbors.listNeighbors(
      create(ListNeighborsRequestSchema, { pageSize: 1, pageToken: token }), call,
    );
    pages++;
    rows += resp.neighbors.length;
    if (!resp.nextPageToken) {
      process.stdout.write(`neighbors: ${rows} rows in ${pages} pages\n`);
      break;
    }
    token = resp.nextPageToken;
  }

  // 2. Read best routes within the filter, one route per page.
  let first: Route | undefined;
  rows = 0;
  token = "";
  for (;;) {
    const resp = await rib.listBestRoutes(create(ListRoutesRequestSchema, {
      prefixFilter: args.filterPrefix,
      prefixFilterLength: args.prefixLength,
      longerPrefixes: true,
      pageSize: 1,
      pageToken: token,
    }), call);
    rows += resp.routes.length;
    if (!first && resp.routes.length > 0) first = resp.routes[0];
    if (!resp.nextPageToken) break;
    token = resp.nextPageToken;
  }
  process.stdout.write(`best routes in ${args.filter}: ${rows}\n`);

  // 3. Explain the first matching best route when one is present.
  if (first) {
    const explained = await rib.explainBestPath(create(ExplainBestPathRequestSchema, {
      prefix: first.prefix, prefixLength: first.prefixLength,
    }), call);
    process.stdout.write(`explain ${first.prefix}/${first.prefixLength}: reason=${explained.bestReason}\n`);
  } else {
    process.stdout.write("explain: no matching best route\n");
  }

  // 4. Read daemon metrics.
  const metrics = await control.getMetrics(create(MetricsRequestSchema, {}), call);
  process.stdout.write(`metrics: ${Buffer.byteLength(metrics.prometheusText, "utf8")} bytes\n`);
}

main().catch((err) => {
  process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
