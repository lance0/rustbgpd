// Exercise the example over gRPC with a restart between two pages.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http2";
import { test } from "node:test";
import { Code, ConnectError } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";
import { EventService, NeighborService, RibService } from "./gen/rustbgpd_pb.js";

for (const list of ["neighbors", "routes"]) {
  for (const mode of ["restart", "invalid first page", "aborted"]) {
    test(`${list}: ${mode}`, async (t) => {
      const tokens: string[] = [];
      function next(which: string, token: string) {
        if (which !== list) return "";
        tokens.push(token);
        if (mode === "invalid first page" || token) {
          throw new ConnectError("rejected", mode === "aborted" ? Code.Aborted : Code.InvalidArgument);
        }
        return tokens.length === 1 ? "old" : "";
      }
      const server = createServer(connectNodeAdapter({ routes(router) {
        router.service(EventService, { async *watchEvents(_, ctx) {
          yield { summary: "live" };
          await once(ctx.signal, "abort");
        }});
        router.service(NeighborService, { listNeighbors(req) {
          return { neighbors: [{}], nextPageToken: next("neighbors", req.pageToken) };
        }});
        router.service(RibService, {
          listBestRoutes(req) {
            const nextPageToken = next("routes", req.pageToken);
            const prefix = nextPageToken ? "198.51.100.1" : "198.51.100.2";
            return { routes: [{ prefix, prefixLength: 32 }], nextPageToken };
          },
          explainBestPath() { return { bestReason: "chosen" }; },
        });
      }}));
      server.listen(0, "127.0.0.1");
      t.after(() => { server.close(); });
      await once(server, "listening");
      const address = server.address();
      assert(address && typeof address !== "string");
      const child = spawn(process.execPath, ["--import", "tsx", "main.ts", "--target", `127.0.0.1:${address.port}`],
        { timeout: 10_000, killSignal: "SIGKILL" });
      let output = "", errors = "";
      child.stderr.on("data", chunk => { errors += chunk; });
      child.stdout.on("data", chunk => {
        output += chunk;
        if (output.includes("event BGP_EVENT_TYPE_")) child.kill("SIGTERM");
      });
      const [status, signal] = await once(child, "close");
      assert.notEqual(signal, "SIGKILL", "client timed out");
      if (mode === "invalid first page") {
        assert.equal(status, 1);
        assert.match(errors, /InvalidArgument/);
        assert.deepEqual(tokens, [""]);
      } else {
        assert.deepEqual(tokens, ["", "old", ""]);
        assert.match(output, /neighbors: 1 rows in 1 pages\nbest routes in .*: 1\nexplain 198.51.100.2\/32/);
      }
    });
  }
}
