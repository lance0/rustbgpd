import { ConnectError, createClient } from "@connectrpc/connect";
import { createGrpcTransport } from "@connectrpc/connect-node";
import { createInterface } from "node:readline";
import { InjectionService } from "./gen/rustbgpd_pb.ts";

const transport = createGrpcTransport({
  baseUrl: "http://localhost",
  nodeOptions: { path: process.env.SOCKET },
  defaultTimeoutMs: 10_000,
});
const client = createClient(InjectionService, transport);
for await (const line of createInterface({ input: process.stdin })) {
  const [verb, prefix] = line.split(" ");
  try {
    if (verb === "add") {
      await client.addLeasedPath({
        path: { prefix, prefixLength: 32, nextHop: "192.0.2.1" },
        lease: { owner: "ts", leaseSeconds: 1800 },
      });
    } else if (verb === "del") {
      await client.deletePath({ prefix, prefixLength: 32, owner: "ts" });
    } else {
      throw new Error("invalid operation");
    }
    console.log("OK");
  } catch (error) {
    console.log("ERR", ConnectError.from(error).code);
  }
}
