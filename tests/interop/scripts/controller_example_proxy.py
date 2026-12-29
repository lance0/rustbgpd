#!/usr/bin/env python3
"""Fault-injecting proxy for the Python controller example interop test.

Forwards the controller services to a rustbgpd TCP listener, preserving the
caller's authorization metadata. A loopback HTTP control port queues one-shot
faults per method: unavailable, lost_after, lag, or an explicit final status.
"""

import argparse
import json
import threading
from concurrent import futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import grpc
import rustbgpd_pb2

LOCK = threading.Lock()
FAULTS = {}
STATS = {}
STATUS_FAULTS = {
    "permission_denied": grpc.StatusCode.PERMISSION_DENIED,
    "unauthenticated": grpc.StatusCode.UNAUTHENTICATED,
    "unimplemented": grpc.StatusCode.UNIMPLEMENTED,
}


def take_fault(method):
    with LOCK:
        queue = FAULTS.get(method, [])
        while queue:
            action, count = queue[0]
            if count <= 0:
                queue.pop(0)
                continue
            queue[0] = (action, count - 1)
            if queue[0][1] == 0:
                queue.pop(0)
            return action
    return None


def bump(method):
    with LOCK:
        STATS[method] = STATS.get(method, 0) + 1


def auth_metadata(context):
    return tuple((key, value) for key, value in context.invocation_metadata()
                 if key == "authorization")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--listen", default="0.0.0.0:50051")
    parser.add_argument("--control", default="0.0.0.0:50052")
    args = parser.parse_args()
    channel = grpc.insecure_channel(args.upstream)

    def forward_error(context, error):
        if error.code() is not grpc.StatusCode.CANCELLED:
            # The controller reads ErrorInfo from the grpc-status-details-bin trailer.
            context.set_trailing_metadata(error.trailing_metadata() or ())
            context.abort(error.code(), error.details() or "")

    def unary(path, method):
        def handler(request, context):
            action = take_fault(method)
            bump(method)
            if action == "unavailable":
                context.abort(grpc.StatusCode.UNAVAILABLE, "injected unavailable")
            if action in STATUS_FAULTS:
                context.abort(STATUS_FAULTS[action], "injected " + action)
            call = channel.unary_unary(path, request_serializer=lambda b: b,
                                       response_deserializer=lambda b: b)
            try:
                response = call(request, timeout=10, metadata=auth_metadata(context))
            except grpc.RpcError as error:
                forward_error(context, error)
                return b""
            if action == "lost_after":
                context.abort(grpc.StatusCode.INTERNAL, "RIB manager dropped reply")
            return response
        return handler

    def stream(path, method):
        def handler(request, context):
            action = take_fault(method)
            bump(method)
            if action == "lag":
                context.send_initial_metadata(())
                yield rustbgpd_pb2.BgpEvent(
                    category=rustbgpd_pb2.EVENT_CATEGORY_ROUTE,
                    event_type=rustbgpd_pb2.BGP_EVENT_TYPE_STREAM_LAGGED,
                    severity=rustbgpd_pb2.EVENT_SEVERITY_WARNING,
                    summary="injected stream gap").SerializeToString()
                return
            call = channel.unary_stream(path, request_serializer=lambda b: b,
                                        response_deserializer=lambda b: b)
            responses = call(request, metadata=auth_metadata(context))
            # A quiet watch blocks below; a client that leaves must release it.
            if not context.add_callback(responses.cancel):
                responses.cancel()
            try:
                responses.initial_metadata()
                context.send_initial_metadata(())
                for response in responses:
                    yield response
            except grpc.RpcError as error:
                forward_error(context, error)
        return handler

    handlers = []
    for name in ("ControlService", "InjectionService", "RibService", "EventService"):
        service = rustbgpd_pb2.DESCRIPTOR.services_by_name[name]
        methods = {}
        for method in service.methods:
            path = f"/{service.full_name}/{method.name}"
            make = stream if method.server_streaming else unary
            wrapper = (grpc.unary_stream_rpc_method_handler if method.server_streaming
                       else grpc.unary_unary_rpc_method_handler)
            methods[method.name] = wrapper(
                make(path, method.name), request_deserializer=lambda b: b,
                response_serializer=lambda b: b)
        handlers.append(grpc.method_handlers_generic_handler(service.full_name, methods))

    class Control(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body):
            payload = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path == "/health":
                self.reply(200, {"ok": True})
            elif self.path == "/stats":
                with LOCK:
                    self.reply(200, {"stats": STATS, "faults": FAULTS})
            else:
                self.reply(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            if self.path == "/fault":
                with LOCK:
                    FAULTS.setdefault(body["method"], []).append(
                        (body["action"], int(body.get("count", 1))))
            elif self.path == "/clear":
                with LOCK:
                    FAULTS.clear()
                    STATS.clear()
            else:
                self.reply(404, {"error": "not found"})
                return
            self.reply(200, {"ok": True})

    host, port = args.control.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), Control)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    grpc_server = grpc.server(futures.ThreadPoolExecutor(max_workers=32))
    grpc_server.add_generic_rpc_handlers(handlers)
    grpc_server.add_insecure_port(args.listen)
    grpc_server.start()
    grpc_server.wait_for_termination()


if __name__ == "__main__":
    main()
