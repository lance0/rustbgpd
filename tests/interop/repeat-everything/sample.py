"""Sample the same process at rest, without treating a high-water RSS as a leak."""

import time
from collections import Counter
from pathlib import Path
from urllib.request import urlopen


# Only counts, never the contents of histories, credentials or routes.
LISTS = {
    "ListConfigHistory": "entries",
    "ListSessionEvents": "events",
    "ListPolicyEvents": "events",
    "ListNeighbors": "neighbors",
    "ListDynamicNeighbors": "ranges",
    "ListPolicies": "policies",
    "ListPeerGroups": "peer_groups",
    "ListNeighborSets": "neighbor_sets",
    "ListConditionalAdvertisements": "definitions",
    "ListFibTables": "tables",
    "ListCaches": "caches",
    "ListBestRoutes": "routes",
    "ListBestEvpnRoutes": "routes",
    "ListFlowSpecRoutes": "routes",
}


def pages(lab, method, field, **request):
    total = 0
    while True:
        response = lab.rpc(method, **request)
        total += len(getattr(response, field))
        if not getattr(response, "next_page_token", ""):
            return total
        request["page_token"] = response.next_page_token


def lists(lab):
    sizes = {method: pages(lab, method, field) for method, field in LISTS.items()}
    sizes["ListEvpnEvents"] = pages(lab, "ListEvpnEvents", "events")
    leases = lab.rpc("ListInjectionLeases").leases
    sizes["ListInjectionLeases"] = len(leases)
    sizes["ListLeasedKeys"] = sum(pages(lab, "ListLeasedKeys", "keys", owner=row.owner)
                                   for row in leases)
    record = lab.rpc("GetLastSighupReload").record
    for name in ("applied", "unapplied", "pending_restart_required_fields"):
        sizes[name] = len(getattr(record, name))
    return sizes


def scrape(lab):
    with urlopen(f"http://127.0.0.1:{lab.metrics_port}/metrics", timeout=10) as response:
        text = response.read().decode()
    series = Counter()
    gauges = Counter()
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        key, value = line.rsplit(" ", 1)
        family = key.partition("{")[0]
        series[family] += 1
        if family.endswith(("_depth", "_entries", "_in_flight", "_retained", "_pending_peers")) or family in (
            "bgp_rib_attr_intern_global_size", "jemalloc_allocated_bytes", "lab_runtime_alive_tasks",
        ):
            gauges[family] += int(float(value))
    if not gauges["lab_runtime_alive_tasks"] or not gauges["jemalloc_allocated_bytes"]:
        raise RuntimeError("build rustbgpd with bench-internals and the default allocator")
    return series, dict(gauges)


def sample(lab):
    if not lab.rpc("GetHealth").healthy:
        raise RuntimeError("daemon unhealthy")
    proc = Path(f"/proc/{lab.process.pid}")
    previous = None
    deadline = time.monotonic() + 15
    while True:
        sizes = lists(lab)
        # Let the last request's handler and the 10 ms runtime probe settle.
        time.sleep(0.08)
        series, gauges = scrape(lab)
        allocated = gauges.pop("jemalloc_allocated_bytes")
        tasks = gauges.pop("lab_runtime_alive_tasks")
        sizes.update(gauges)
        files = [p.stat().st_size for p in lab.state.rglob("*") if p.is_file()]
        current = dict(fds=len(list((proc / "fd").iterdir())),
                       threads=len(list((proc / "task").iterdir())), tasks=tasks,
                       series=series.total(), state_bytes=sum(files), state_files=len(files),
                       lists=sizes)
        if current == previous and not any(gauges.get(name, 0) for name in (
            "bgp_grpc_requests_in_flight", "bgp_rib_ingest_channel_depth",
            "bgp_peer_outbound_queue_depth", "bgp_rib_outbound_registration_pending_peers",
        )):
            break
        if time.monotonic() > deadline:
            raise TimeoutError(f"not quiet: {previous} -> {current}")
        previous = current
    rss = next(int(line.split()[1]) * 1024 for line in (proc / "smaps_rollup").read_text().splitlines()
               if line.startswith("Rss:"))
    return dict(allocated=allocated, rss=rss, **current, families=series)


def increases(before, after):
    for group in (None, "lists", "families"):
        left, right = (before[group], after[group]) if group else (before, after)
        for name, value in right.items():
            if isinstance(value, int) and value > left.get(name, 0):
                yield name
