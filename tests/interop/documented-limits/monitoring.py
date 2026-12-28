"""Live documented limits for BMP, gNMI, MRT, metrics HTTP, logs and files."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import re, socket, struct, subprocess, tarfile, threading, time
from github.com.openconfig.gnmi.proto.gnmi import gnmi_pb2, gnmi_pb2_grpc
from lab import Lab, config, pb, grpc, refused, until
SESSION_STATE = ("network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]"
                 "/bgp/neighbors/neighbor[neighbor-address=*]/state/session-state")
def _metric(text, name):
    m = re.search(r"(?m)^" + re.escape(name) + r" (\S+)$", text)
    return float(m.group(1)) if m else None
def _path(leaf="as"):
    e = [("network-instances", {}), ("network-instance", {"name": "DEFAULT"}), ("protocols", {}),
         ("protocol", {"identifier": "BGP", "name": "BGP"}), ("bgp", {})]
    e += ([("neighbors", {}), ("neighbor", {"neighbor-address": "*"}), ("state", {}), ("session-state", {})]
          if leaf == "session-state" else [("global", {}), ("state", {}), (leaf, {})])
    return gnmi_pb2.Path(elem=[gnmi_pb2.PathElem(name=n, key=k) for n, k in e])
@contextmanager
def _dialout_sink():
    state = {"messages": [], "lock": threading.Lock()}
    def publish(requests, context):
        def drain():
            try:
                for message in requests:
                    with state["lock"]: state["messages"].append(message)
            except grpc.RpcError: pass
        threading.Thread(target=drain, daemon=True).start()
        yield b""
        while context.is_active(): time.sleep(0.05)
    server = grpc.server(ThreadPoolExecutor(max_workers=8))
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
        "rustbgpd.gnmi_dialout.v1.GnmiDialout",
        {"Publish": grpc.stream_stream_rpc_method_handler(
            publish, request_deserializer=lambda b: b, response_serializer=lambda b: b)}),))
    port = server.add_insecure_port("127.0.0.1:0"); server.start()
    state["address"] = f"127.0.0.1:{port}"
    try: yield state
    finally: server.stop(0).wait()
def _http(data):
    sock = socket.create_connection(("127.0.0.1", 9179), timeout=3); sock.sendall(data); out = b""
    try:
        while chunk := sock.recv(65536): out += chunk
        return out
    finally: sock.close()
def case_bmp_receiver_and_config_ranges():
    with socket.create_server(("127.0.0.1", 0)) as sink:
        sink.settimeout(5)
        addr = f'address = "127.0.0.1:{sink.getsockname()[1]}"'
        bmp = lambda body: config(extra='[bmp]\nsys_name = "probe-sys"\nsys_descr = "probe-desc"\n[[bmp.collectors]]\n' + body + "\n")
        with Lab(bmp(addr + '\nversion = 4\nmonitor = ["rib_in_pre", "loc_rib"]\nreconnect_interval = 1')) as d:
            with sink.accept()[0] as conn, conn.makefile("rb") as stream:
                v, length, kind = struct.unpack("!BIB", stream.read(6))
                body = stream.read(length - 6)
                assert v == 4 and kind == 4 and b"probe-sys" in body and b"probe-desc" in body
            d.plan(bmp(addr + '\nversion = 3\nmonitor = ["rib_in_pre", "rib_out_post", "loc_rib"]\nreconnect_interval = 1'))
            for body, pat in [(addr + "\nreconnect_interval = 0", "reconnect_interval must be > 0"), (addr + "\nmonitor = []", "monitor must not be empty"),
                              (addr + "\nversion = 5", "version must be 3 or 4"), ('address = "127.0.0.1:0"', "port must be > 0"),
                              (addr + '\n[[bmp.collectors]]\n' + addr, "duplicate address")]:
                with d.unchanged(), refused("INVALID_ARGUMENT", pat): d.plan(bmp(body))
def case_gnmi_path_and_interval_limits():
    with Lab(config()) as d:
        stub = gnmi_pb2_grpc.gNMIStub(d.channel); path = _path("as")
        with refused("INVALID_ARGUMENT", "requires at least one path"): stub.Get(gnmi_pb2.GetRequest(path=[]))
        stub.Get(gnmi_pb2.GetRequest(path=[path] * 16))
        with refused("INVALID_ARGUMENT", "supports at most 16 paths"): stub.Get(gnmi_pb2.GetRequest(path=[path] * 17))
        sub = lambda mode=gnmi_pb2.SubscriptionMode.SAMPLE, p=path, interval=0, heartbeat=0: gnmi_pb2.Subscription(
            path=p, mode=mode, sample_interval=interval, heartbeat_interval=heartbeat)
        request = lambda *subs, mode=gnmi_pb2.SubscriptionList.Mode.STREAM: gnmi_pb2.SubscribeRequest(
            subscribe=gnmi_pb2.SubscriptionList(subscription=list(subs), mode=mode))
        once = gnmi_pb2.SubscriptionList.Mode.ONCE
        with refused("INVALID_ARGUMENT", "requires at least one subscription"):
            list(stub.Subscribe(iter([request(mode=once)]), timeout=2))
        with refused("INVALID_ARGUMENT", "supports at most 16 paths"):
            list(stub.Subscribe(iter([request(*[sub()] * 17, mode=once)]), timeout=2))
        assert list(stub.Subscribe(iter([request(*[sub()] * 16, mode=once)]), timeout=2))
        for interval in (0, 10**9, 3600 * 10**9):
            call = stub.Subscribe(iter([request(sub(interval=interval))]), timeout=3); assert next(call); call.cancel()
        for interval in (999_999_999, 3600 * 10**9 + 1):
            with refused("INVALID_ARGUMENT", "outside supported range"):
                next(stub.Subscribe(iter([request(sub(interval=interval))]), timeout=2))
        change = gnmi_pb2.SubscriptionMode.ON_CHANGE; spath = _path("session-state")
        for heartbeat in (0, 10**9, 3600 * 10**9):
            call = stub.Subscribe(iter([request(sub(change, spath, heartbeat=heartbeat))]), timeout=3)
            assert next(call); call.cancel()
        with refused("INVALID_ARGUMENT", "heartbeat_interval .* outside supported range"):
            next(stub.Subscribe(iter([request(sub(change, spath, heartbeat=3600 * 10**9 + 1))]), timeout=2))
        with refused("INVALID_ARGUMENT", "STREAM subscription accepts only its initial SubscriptionList"):
            list(stub.Subscribe(iter([request(sub()), request(sub())]), timeout=2))
def case_stream_slot_limits():
    with Lab(config()) as d:
        stub = gnmi_pb2_grpc.gNMIStub(d.channel)
        req = gnmi_pb2.SubscribeRequest(subscribe=gnmi_pb2.SubscriptionList(subscription=[
            gnmi_pb2.Subscription(path=_path("as"), mode=gnmi_pb2.SubscriptionMode.SAMPLE, sample_interval=10**9)]))
        calls = [stub.Subscribe(iter([req]), timeout=15) for _ in range(64)]
        try:
            for call in calls: assert next(call)
            with refused("RESOURCE_EXHAUSTED", "gNMI Subscribe stream limit reached"): list(stub.Subscribe(iter([req]), timeout=5))
            calls.pop().cancel()
            def replacement():
                call = stub.Subscribe(iter([req]), timeout=5)
                try:
                    next(call)
                    return call
                except grpc.RpcError as e:
                    if e.code() != grpc.StatusCode.RESOURCE_EXHAUSTED:
                        raise
            calls.append(until(replacement))
        finally:
            for call in calls: call.cancel()
def case_gnmi_dialout_receiver_and_reload():
    with _dialout_sink() as sink:
        def dialout(**over):
            o = dict(name="c1", address=sink["address"], paths='["' + SESSION_STATE + '"]', mode="sample",
                     sample_interval=1, backoff_initial=1, backoff_max=30); o.update(over)
            return config(extra=f'''[gnmi_dialout]\n[[gnmi_dialout.targets]]\nname = "{o['name']}"\naddress = "{o['address']}"\n'''
                                f'paths = {o["paths"]}\nmode = "{o["mode"]}"\nsample_interval = {o["sample_interval"]}\n'
                                f'backoff_initial = {o["backoff_initial"]}\nbackoff_max = {o["backoff_max"]}\n')
        cfg = dialout(); connected = 'gnmi_dialout_connected{target="c1"}'
        with Lab(cfg) as d:
            until(lambda: _metric(d.metrics(), connected) == 1 and sink["messages"])
            until(lambda: any(gnmi_pb2.SubscribeResponse.FromString(m).sync_response for m in list(sink["messages"])))
            assert _metric(d.metrics(), 'gnmi_dialout_queue_depth{target="c1"}') == 0
            assert (_metric(d.metrics(), 'gnmi_dialout_last_publish_timestamp_seconds{target="c1"}') or 0) > 0
            d.plan(dialout(sample_interval=3600)); d.plan(dialout(backoff_initial=1, backoff_max=1))
            for over, pat in [(dict(sample_interval=0), "sample_interval must be > 0"), (dict(sample_interval=3601), "outside supported range"),
                              (dict(backoff_initial=0), "backoff_initial must be > 0"),
                              (dict(backoff_initial=10, backoff_max=5), "backoff_max must be >= backoff_initial"),
                              (dict(name=""), "name must not be empty"), (dict(address="127.0.0.1:0"), "port must be > 0")]:
                with refused("INVALID_ARGUMENT", pat): d.plan(dialout(**over))
            with refused("INVALID_ARGUMENT", "duplicate name"):
                d.plan(dialout() + f'[[gnmi_dialout.targets]]\nname = "c1"\naddress = "{sink["address"]}"\npaths = ["{SESSION_STATE}"]\n')
            d.reload(config()); until(lambda: _metric(d.metrics(), connected) is None)
            before = len(sink["messages"]); d.reload(cfg)
            until(lambda: _metric(d.metrics(), connected) == 1 and len(sink["messages"]) > before)
            assert d.effective().count("[[gnmi_dialout.targets]]") == 1
def case_mrt_files_retention_and_config_ranges():
    out = Path("/tmp/mrt-retention"); out.mkdir(mode=0o700)
    for name, data in [("rib.20260101.000000.000000001.mrt", b"old-1"), ("rib.20260101.000000.000000002.mrt.gz", b"old-2"),
                       ("rib.notes", b"keep"), ("other.20260101.000000.000000000.mrt", b"other"),
                       (".rib.20260101.000000.000000000.mrt.tmp", b"stage")]: (out / name).write_bytes(data)
    base = f'[mrt]\noutput_dir = "{out}"\ndump_interval = 3600\nfile_prefix = "rib"\nmax_files = 3\n'
    with Lab(config(extra=base)) as d:
        matching = lambda: sorted(p for p in out.iterdir() if re.fullmatch(r"rib\.\d{8}\.\d{6}\.\d{9}\.mrt(\.gz)?", p.name))
        d.cli("mrt-dump"); assert len(matching()) == 3 and (out / "rib.20260101.000000.000000001.mrt").exists()
        published = Path(d.service("Control").TriggerMrtDump(pb.TriggerMrtDumpRequest()).file_path)
        assert len(matching()) == 3 and published.exists() and (published.stat().st_mode & 0o777) == 0o600
        assert not (out / "rib.20260101.000000.000000001.mrt").exists() and (out / "rib.20260101.000000.000000002.mrt.gz").exists()
        assert (out / "rib.notes").exists() and (out / "other.20260101.000000.000000000.mrt").exists()
        assert not (out / ".rib.20260101.000000.000000000.mrt.tmp").exists()
        assert (_metric(d.metrics(), "mrt_last_dump_success_timestamp_seconds") or 0) > 0
        d.plan(config(extra=base.replace("max_files = 3", "max_files = 1")))
        for extra, pat in [(base.replace("dump_interval = 3600", "dump_interval = 0"), r"mrt\.dump_interval 0 must be > 0"),
                           (base.replace("max_files = 3", "max_files = 0"), r"mrt\.max_files 0 must be > 0"),
                           (base.replace('file_prefix = "rib"', 'file_prefix = ""'), "file_prefix must be a nonempty filename component"),
                           (base.replace('file_prefix = "rib"', 'file_prefix = "a/b"'), "without separators"),
                           (base.replace(f'output_dir = "{out}"', 'output_dir = ""'), "output_dir must not be empty")]:
            with refused("INVALID_ARGUMENT", pat): d.plan(config(extra=extra))
def case_mrt_prefix_length_and_disabled():
    with Lab(config()) as d:
        with refused("FAILED_PRECONDITION", "MRT export is not configured"):
            d.service("Control").TriggerMrtDump(pb.TriggerMrtDumpRequest())
    for length in (220, 221):
        out = Path(f"/tmp/mrt-prefix-{length}"); out.mkdir(mode=0o700)
        cfg = config(extra=f'[mrt]\noutput_dir = "{out}"\ndump_interval = 3600\nfile_prefix = "{"p" * length}"\n')
        with Lab(cfg) as d:
            ctrl = d.service("Control")
            if length == 220:
                path = Path(ctrl.TriggerMrtDump(pb.TriggerMrtDumpRequest()).file_path)
                assert path.exists() and path.name.startswith("p" * 220 + ".")
            else:
                with refused("INTERNAL", "file_prefix exceeds the output directory limit of 220 bytes"):
                    ctrl.TriggerMrtDump(pb.TriggerMrtDumpRequest())
                assert _metric(d.metrics(), 'mrt_dump_failures_total{stage="preflight"}') == 1
def case_metrics_http_limits():
    with Lab(config()):
        line = lambda total: b"GET /livez HTTP/1.1" + b" " * (total - 20) + b"\n"; assert b"200 OK" in _http(line(8192))
        above = _http(line(8193)); assert b"400 Bad Request" in above and b"Request Line Too Long" in above
        assert b"200 OK" in _http(b"GET /livez HTTP/1.1\r\nHost: x\r\n\r\n")
        idle = [socket.create_connection(("127.0.0.1", 9179), timeout=2) for _ in range(64)]
        try:
            time.sleep(0.1)
            sock = socket.create_connection(("127.0.0.1", 9179), timeout=3); sock.settimeout(3)
            sock.sendall(b"GET /livez HTTP/1.1\r\nHost: x\r\n\r\n")
            response = sock.recv(4096); sock.close(); assert b"200 OK" in response
            idle[0].settimeout(2); assert idle[0].recv(16) == b""
        finally:
            for sock in idle: sock.close()
        assert b"200 OK" in _http(b"GET /livez HTTP/1.1\r\nHost: x\r\n\r\n")
def case_credential_file_limits():
    good = Path("/tmp/token.good"); good.write_text("secret\n"); good.chmod(0o600); link = Path("/tmp/token.link"); link.symlink_to(good)
    big = Path("/tmp/token.big"); big.write_bytes(b"a" * (4 * 1024 * 1024 + 1)); big.chmod(0o600); world = Path("/tmp/token.world"); world.write_text("secret\n"); world.chmod(0o666)
    empty = Path("/tmp/token.empty"); empty.write_text(" \n"); empty.chmod(0o600)
    edge = Path("/tmp/token.edge"); edge.write_bytes(b"a" * (4 * 1024 * 1024)); edge.chmod(0o600)
    with Lab(config()) as d:
        candidate = lambda p: config(extra=f'[global.telemetry.grpc_uds]\npath = "/run/lab/grpc.sock"\ntoken_file = "{p}"\n')
        d.plan(candidate(good)); d.plan(candidate(link)); d.plan(candidate(edge))
        for path, pat in [(big, "larger than 4194304 bytes"), (world, "world-writable"),
                          (Path("/tmp"), "not a regular file"), (empty, "must contain a non-empty token")]:
            with refused("INVALID_ARGUMENT", pat): d.plan(candidate(path))
def case_doctor_log_tail_and_panic_files():
    with Lab(config()) as d:
        source = Path("/tmp/doctor-source.log"); source.write_text("".join(f"line {i}\n" for i in range(1, 1501))); crashes = Path("/run/lab/crash"); crashes.mkdir(exist_ok=True)
        base = 'message = "synthetic"\nlocation = "x:1:1"\nthread = "main"\nversion = "test"\ntimestamp_unix_seconds = 1\n'; bundle = Path("/tmp/doctor.tar.gz")
        for i in range(12):
            body = base + "#" * (65536 + (i == 11) - len(base)) if i >= 10 else base
            (crashes / f"panic-{i:010}-000-1-0.toml").write_text(body)
        result = subprocess.run(["rbgp", "-s", d.addr, "doctor", "--log-file", str(source), "--output", str(bundle)], text=True, timeout=20, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert result.returncode == 2 and bundle.exists(), result.stdout[-1500:]
        with tarfile.open(bundle) as archive:
            names = archive.getnames(); tail = archive.extractfile(next(n for n in names if n.endswith("logs/tail-1000.jsonl"))).read().decode().splitlines()
            assert (len(tail), tail[0], tail[-1]) == (1000, "line 501", "line 1500")
            assert len([n for n in names if "/crashes/" in n]) == 9 and not any("0011-000" in n for n in names)
            big = next(n for n in names if "0010-000" in n); assert len(archive.extractfile(big).read()) == 65536
