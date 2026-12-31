// Read-only rustbgpd.v1 client: an event watch, paged neighbors, filtered
// best-route paging, and explanation of the first match over a Unix socket or
// TCP. It follows events until interrupted, reopening the watch and refreshing
// the snapshot after a gap, disconnect, or daemon restart.
// Generated stubs are not committed; see README.md for the exact command.
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, createClient, type Client, type Interceptor } from "@connectrpc/connect";
import { createGrpcTransport } from "@connectrpc/connect-node";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import process from "node:process";
import {
  BgpEventType, EventCategory, EventService, ExplainBestPathRequestSchema,
  ListNeighborsRequestSchema, ListRoutesRequestSchema, NeighborService,
  RibService, WatchEventsRequestSchema,
  type BgpEvent, type Route,
} from "./gen/rustbgpd_pb.js";

const CALL_TIMEOUT_MS = 5_000;
const RETRY_ATTEMPTS = 4;
const INITIAL_DELAY_MS = 500;
const MAX_DELAY_MS = 5_000;
const CALL = { timeoutMs: CALL_TIMEOUT_MS };

function usage(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

type Args = {
  socket: string;
  target: string;
  filter: string;
  filterPrefix: string;
  prefixLength: number;
  token: string;
  tlsCa?: Buffer;
  tlsCert?: Buffer;
  tlsKey?: Buffer;
};

function parseArgs(argv: string[]): Args {
  let socket = "";
  let target = "";
  let filter = "198.51.100.0/24";
  let tokenFile = "";
  let tlsCaFile = "";
  let tlsCertFile = "";
  let tlsKeyFile = "";
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!value) usage("usage: main.ts (--socket PATH | --target HOST:PORT) [--filter PREFIX/LENGTH] [--token-file PATH] [--tls-ca PATH --tls-cert PATH --tls-key PATH]");
    if (key === "--socket") socket = value;
    else if (key === "--target") target = value;
    else if (key === "--filter") filter = value;
    else if (key === "--token-file") tokenFile = value;
    else if (key === "--tls-ca") tlsCaFile = value;
    else if (key === "--tls-cert") tlsCertFile = value;
    else if (key === "--tls-key") tlsKeyFile = value;
    else usage(`unknown option: ${key}`);
  }
  if (Boolean(socket) === Boolean(target)) usage("error: give exactly one of --socket or --target");
  if ((tlsCaFile || tlsCertFile || tlsKeyFile) && !target) usage("error: TLS options require --target");
  if (Boolean(tlsCertFile) !== Boolean(tlsKeyFile)) usage("error: --tls-cert and --tls-key must be supplied together");
  if (tlsCertFile && !tlsCaFile) usage("error: --tls-cert and --tls-key require --tls-ca");
  if (tokenFile && target && !tlsCaFile && !loopback(target)) {
    usage("error: --token-file requires --tls-ca unless --target is on this host (localhost, 127.0.0.1)");
  }
  const match = /^([^/]+)\/(\d+)$/.exec(filter);
  if (!match) usage("error: --filter must be PREFIX/LENGTH, for example 198.51.100.0/24");
  const family = isIP(match[1]);
  const prefixLength = Number(match[2]);
  if (family === 0 || !Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > (family === 6 ? 128 : 32)) {
    usage("error: --filter address or prefix length is not valid for its family");
  }
  let token = "";
  if (tokenFile) {
    token = readFileSync(tokenFile, "utf8").trim();
    if (!token) usage(`error: empty bearer token file ${tokenFile}`);
  }
  return {
    socket, target, filter, filterPrefix: match[1], prefixLength, token,
    tlsCa: tlsCaFile ? readFileSync(tlsCaFile) : undefined,
    tlsCert: tlsCertFile ? readFileSync(tlsCertFile) : undefined,
    tlsKey: tlsKeyFile ? readFileSync(tlsKeyFile) : undefined,
  };
}

// Whether a plaintext connection to target stays on this host.
function loopback(target: string): boolean {
  const match = /^(?:\[([^\]]+)\]|([^:\[\]@/?#]+)):\d+$/.exec(target);
  if (!match) return false;
  const bracketed = match[1] !== undefined;
  const host = bracketed ? match[1] : match[2];
  if (host === "localhost" && !bracketed) return true;
  if (!bracketed && isIP(host) !== 4) return false;
  let canonical: string;
  try {
    canonical = new URL(`http://${bracketed ? `[${host}]` : host}`).hostname;
  } catch {
    return false;
  }
  if (canonical.startsWith("[") && canonical.endsWith("]")) {
    return canonical === "[::1]";
  }
  return /^127(\.\d{1,3}){3}$/.test(canonical);
}

function bearer(token: string): Interceptor {
  return (next) => async (req) => {
    req.header.set("authorization", `Bearer ${token}`);
    return await next(req);
  };
}

function retryable(code: Code): boolean {
  return code === Code.Unavailable || code === Code.DeadlineExceeded || code === Code.ResourceExhausted;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

async function unary<T>(what: string, signal: AbortSignal, call: () => Promise<T>): Promise<T> {
  let delay = INITIAL_DELAY_MS;
  for (let attempt = 1; ; attempt++) {
    try {
      return await call();
    } catch (err) {
      const error = ConnectError.from(err);
      if (signal.aborted || error.code === Code.Aborted || !retryable(error.code) || attempt === RETRY_ATTEMPTS) {
        throw error;
      }
      process.stderr.write(`${what}: ${error.message}; retrying in ${delay} ms\n`);
      await sleep(delay, signal);
      delay = Math.min(delay * 2, MAX_DELAY_MS);
    }
  }
}

type Services = {
  neighbors: Client<typeof NeighborService>;
  rib: Client<typeof RibService>;
  events: Client<typeof EventService>;
};

type WatchHandle = {
  header: Promise<void>;
  iterator: AsyncIterator<BgpEvent>;
  first: Promise<IteratorResult<BgpEvent>>;
  close: (cancel?: boolean) => void;
};

function openWatch(events: Client<typeof EventService>, signal: AbortSignal): WatchHandle {
  const abort = new AbortController();
  if (signal.aborted) abort.abort();
  const onAbort = () => abort.abort();
  signal.addEventListener("abort", onAbort, { once: true });
  let resolveHeader!: () => void;
  let rejectHeader!: (error: unknown) => void;
  const header = new Promise<void>((resolve, reject) => {
    resolveHeader = resolve;
    rejectHeader = reject;
  });
  const stream = events.watchEvents(create(WatchEventsRequestSchema, {
    categories: [EventCategory.ROUTE],
  }), {
    signal: abort.signal,
    // Response headers arrive only after the daemon subscribed to every
    // requested source.
    onHeader: () => resolveHeader(),
  });
  const iterator = stream[Symbol.asyncIterator]();
  // Start the call so headers arrive before the snapshot. One next() is
  // outstanding while snapshot() runs; its result is handled afterwards.
  const first = iterator.next();
  first.then((result) => {
    if (result.done) rejectHeader(new ConnectError("stream ended before response headers", Code.Unavailable));
  }, (err) => rejectHeader(ConnectError.from(err)));
  return {
    header, iterator, first,
    close: (cancel = true) => {
      signal.removeEventListener("abort", onAbort);
      if (cancel) abort.abort();
    },
  };
}

function restartWalk(err: unknown, token: string): boolean {
  const code = ConnectError.from(err).code;
  // A restart invalidates the previous daemon's tokens, not the filters.
  return code === Code.Aborted || (token !== "" && code === Code.InvalidArgument);
}

async function snapshot(services: Services, args: Args, signal: AbortSignal): Promise<void> {
  // 1. List neighbors, one row per page.
  let token = "";
  let pages = 0;
  let rows = 0;
  for (;;) {
    try {
      const resp = await unary("listNeighbors", signal, () =>
        services.neighbors.listNeighbors(create(ListNeighborsRequestSchema, { pageSize: 1, pageToken: token }), { ...CALL, signal }),
      );
      pages++;
      rows += resp.neighbors.length;
      if (!resp.nextPageToken) {
        process.stdout.write(`neighbors: ${rows} rows in ${pages} pages\n`);
        break;
      }
      token = resp.nextPageToken;
    } catch (err) {
      if (!restartWalk(err, token)) throw err;
      process.stderr.write("neighbor listing changed; restarting walk\n");
      token = "";
      pages = 0;
      rows = 0;
    }
  }

  // 2. Read best routes within the filter, one route per page.
  let first: Route | undefined;
  rows = 0;
  token = "";
  for (;;) {
    try {
      const resp = await unary("listBestRoutes", signal, () =>
        services.rib.listBestRoutes(create(ListRoutesRequestSchema, {
          prefixFilter: args.filterPrefix,
          prefixFilterLength: args.prefixLength,
          longerPrefixes: true,
          pageSize: 1,
          pageToken: token,
        }), { ...CALL, signal }),
      );
      rows += resp.routes.length;
      if (!first && resp.routes.length > 0) first = resp.routes[0];
      if (!resp.nextPageToken) break;
      token = resp.nextPageToken;
    } catch (err) {
      if (!restartWalk(err, token)) throw err;
      process.stderr.write("route listing changed; restarting walk\n");
      token = "";
      rows = 0;
      first = undefined;
    }
  }
  process.stdout.write(`best routes in ${args.filter}: ${rows}\n`);

  // 3. Explain the first matching best route when one is present.
  if (!first) {
    process.stdout.write("explain: no matching best route\n");
    return;
  }
  try {
    const explained = await unary("explainBestPath", signal, () =>
      services.rib.explainBestPath(create(ExplainBestPathRequestSchema, {
        prefix: first.prefix, prefixLength: first.prefixLength,
      }), { ...CALL, signal }),
    );
    process.stdout.write(`explain ${first.prefix}/${first.prefixLength}: reason=${explained.bestReason}\n`);
  } catch (err) {
    // The route can be withdrawn between the listing and this call.
    if (ConnectError.from(err).code === Code.NotFound) {
      process.stdout.write("explain: no matching best route\n");
      return;
    }
    throw err;
  }
}

async function run(services: Services, args: Args, signal: AbortSignal): Promise<void> {
  let delay = INITIAL_DELAY_MS;
  while (!signal.aborted) {
    const watch = openWatch(services.events, signal);
    let opened = false;
    let gap = false;
    try {
      // Snapshot after subscribing so a change between the listing and the
      // watch is replayed by the buffered stream.
      await watch.header;
      opened = true;
      await snapshot(services, args, signal);
      delay = INITIAL_DELAY_MS;
      let next = watch.first;
      for (;;) {
        const result = await next;
        if (result.done) break;
        const event = result.value;
        if (event.eventType === BgpEventType.STREAM_LAGGED) {
          process.stderr.write("watch gap: reopening the stream and refreshing the snapshot\n");
          gap = true;
          break;
        }
        process.stdout.write(`event BGP_EVENT_TYPE_${BgpEventType[event.eventType]} ${event.summary}\n`);
        next = watch.iterator.next();
      }
      watch.close();
      if (signal.aborted) break;
      if (gap) {
        delay = INITIAL_DELAY_MS;
        continue;
      }
      process.stderr.write(`watch ended; reconnecting in ${delay} ms\n`);
    } catch (err) {
      watch.close(opened);
      if (signal.aborted) break;
      const error = ConnectError.from(err);
      if (!retryable(error.code)) throw error;
      process.stderr.write(`watch error: ${error.message}; reconnecting in ${delay} ms\n`);
    }
    await sleep(delay, signal);
    delay = Math.min(delay * 2, MAX_DELAY_MS);
  }
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const nodeOptions = args.socket
    ? { path: args.socket }
    : args.tlsCa
      ? { ca: args.tlsCa, ...(args.tlsCert ? { cert: args.tlsCert, key: args.tlsKey } : {}) }
      : {};
  const transport = createGrpcTransport({
    baseUrl: args.target ? `${args.tlsCa ? "https" : "http"}://${args.target}` : "http://localhost",
    nodeOptions,
    pingIntervalMs: 30_000,
    pingTimeoutMs: 20_000,
    pingIdleConnection: true,
    interceptors: args.token ? [bearer(args.token)] : [],
  });
  const services: Services = {
    neighbors: createClient(NeighborService, transport),
    rib: createClient(RibService, transport),
    events: createClient(EventService, transport),
  };
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  try {
    await run(services, args, controller.signal);
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}

main().catch((err) => {
  const error = ConnectError.from(err);
  process.stderr.write(`error: ${Code[error.code]}: ${error.rawMessage}\n`);
  process.exit(1);
});
