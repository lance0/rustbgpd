#!/usr/bin/env python3
"""Reflector cutover and rollback lab: FRR 10.7.1 pair <-> rustbgpd pair.

Tests all four (same/different cluster_id) x (with/without inter-pair session)
combinations with two FRR 10.7.1 and two BIRD 2.20.1 clients carrying IPv4,
IPv6, and VPNv4 plus 10 ms bidirectional IPv4/IPv6 UDP probes between clients.
"""
import argparse
import errno
import json
import os
import select
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path

ASN, PORT = 65000, 41210
CLIENTS = [("frr1", "frr", 11), ("frr2", "frr", 12), ("bird1", "bird", 13), ("bird2", "bird", 14)]
PKT, REC = struct.Struct("!BBQQ"), struct.Struct("!BBQQQ")
COMBOS = [(True, False, "same-off"), (True, True, "same-on"), (False, False, "diff-off"), (False, True, "diff-on")]
AFS = ("ipv4 unicast", "ipv6 unicast", "ipv4 vpn")


def run_probe(cid, out_dir):
    targets = [(x, f"198.18.{x}.1", f"2001:db8:c0{x}::1") for _, _, x in CLIENTS if x != cid]
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    for sock, addr in ((s4, f"198.18.{cid}.1"), (s6, f"2001:db8:c0{cid}::1")):
        sock.bind((addr, PORT))
        sock.setblocking(False)
    sf, rf = open(f"{out_dir}/s_{cid}.bin", "wb", buffering=0), open(f"{out_dir}/r_{cid}.bin", "wb", buffering=0)

    def recv_loop():
        while True:
            for sock in select.select([s4, s6], [], [], 0.1)[0]:
                now = time.time_ns()
                while True:
                    try:
                        data, _ = sock.recvfrom(64)
                    except BlockingIOError:
                        break
                    if len(data) == PKT.size:
                        src, fam, seq, _ = PKT.unpack(data)
                        rf.write(REC.pack(1, src, fam, seq, now))

    threading.Thread(target=recv_loop, daemon=True).start()
    seq, nxt = 0, time.monotonic()
    while True:
        seq, now = seq + 1, time.time_ns()
        p4, p6 = PKT.pack(cid, 4, seq, now), PKT.pack(cid, 6, seq, now)
        for pid, v4, v6 in targets:
            for sock, pkt, dst, fam in ((s4, p4, v4, 4), (s6, p6, v6, 6)):
                try:
                    sock.sendto(pkt, (dst, PORT))
                except OSError as exc:
                    if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EINVAL, errno.EAGAIN):
                        raise
                sf.write(REC.pack(0, pid, fam, seq, now))
        nxt += 0.01
        time.sleep(max(0.0, nxt - time.monotonic()))


def dkr(*args, text=None, check=True):
    r = subprocess.run(["docker", *args], input=text, stdin=None if text is not None else subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
    if check and r.returncode:
        raise RuntimeError(f"docker {args}: {r.stdout[-400:]} {r.stderr[-400:]}")
    return r.stdout


def sh(ctr, cmd, text=None, check=True):
    return dkr("exec", *(("-i",) if text is not None else ()), ctr, "sh", "-ec", cmd, text=text, check=check)


def frr_cfg(lan, n, cid=None, inter=False):
    if cid is not None:
        peers = [c for _, _, c in CLIENTS] + [3 if n == 2 else 2] + ([4, 5] if inter else [])
        out = [f"router bgp {ASN}\n bgp router-id 10.231.{lan}.{n}\n bgp cluster-id {cid}\n no bgp default ipv4-unicast\n"
               " timers bgp 10 30\n bgp graceful-restart\n bgp graceful-restart select-defer-time 1",
               *[f" neighbor 10.231.{lan}.{p} remote-as {ASN}\n neighbor 10.231.{lan}.{p} timers connect 1" for p in peers]]
        for af in AFS:
            out += [f" address-family {af}", *[f"  neighbor 10.231.{lan}.{p} activate" + (f"\n  neighbor 10.231.{lan}.{p} route-reflector-client" if p >= 11 else "") for p in peers], " exit-address-family"]
        return "\n".join(out) + "\nexit\n"
    return (f"route-map REJECT_ALL deny 10\nexit\nroute-map OUT6 permit 10\n set ipv6 next-hop global 2001:db8:{lan}::{n}\nexit\n"
            f"route-map OUTV permit 10\n set extcommunity rt 65000:100\nexit\nrouter bgp {ASN}\n bgp router-id 10.231.{lan}.{n}\n"
            " no bgp default ipv4-unicast\n no bgp network import-check\n timers bgp 10 30\n bgp graceful-restart\n bgp graceful-restart select-defer-time 1\n"
            + "".join(f" neighbor 10.231.{lan}.{rr} remote-as {ASN}\n neighbor 10.231.{lan}.{rr} timers connect 1\n" for rr in (2, 3))
            + f" address-family ipv4 unicast\n  network 198.18.{n}.0/24\n" + "".join(f"  neighbor 10.231.{lan}.{rr} activate\n" for rr in (2, 3))
            + f" exit-address-family\n address-family ipv6 unicast\n  network 2001:db8:c0{n}::/48\n"
            + "".join(f"  neighbor 10.231.{lan}.{rr} activate\n  neighbor 10.231.{lan}.{rr} route-map OUT6 out\n" for rr in (2, 3))
            + f" exit-address-family\n address-family ipv4 vpn\n  network 10.{n}.0.0/24 rd 65000:{n} tag 100{n} route-map OUTV\n"
            + "".join(f"  neighbor 10.231.{lan}.{rr} activate\n" for rr in (2, 3)) + " exit-address-family\nexit\n")


def rbgp_cfg(lan, n, cid, inter):
    peers = [(c, True) for _, _, c in CLIENTS] + [(5 if n == 4 else 4, False)] + ([(2, False), (3, False)] if inter else [])
    head = (f'[global]\nasn = {ASN}\nrouter_id = "10.231.{lan}.{n}"\ncluster_id = "{cid}"\nlisten_addresses = ["10.231.{lan}.{n}"]\n'
            'listen_port = 179\nruntime_state_dir = "/state"\nebgp_requires_policy = true\nworker_threads = 2\n'
            '[global.telemetry]\nlog_format = "json"\n[global.telemetry.grpc_uds]\npath = "/state/grpc.sock"\n')
    return head + "".join(f'[[neighbors]]\naddress = "10.231.{lan}.{p}"\nremote_asn = {ASN}\nhold_time = 30\nroute_reflector_client = {str(is_c).lower()}\n'
                          f'local_ipv6_nexthop = "2001:db8:{lan}::{n}"\nfamilies = ["ipv4_unicast", "ipv6_unicast", "l3vpn_ipv4_unicast"]\ngraceful_restart = true\n' for p, is_c in peers)


def bird_cfg(lan, ci, old_up, new_mode):
    peers = ([("rr_old1", 2, "accept"), ("rr_old2", 3, "accept")] if old_up else []) + ([("rr_new1", 4, new_mode), ("rr_new2", 5, new_mode)] if new_mode != "none" else [])
    head = (f"router id 10.231.{lan}.{ci};\nvpn4 table t_vpn4;\nmpls table t_mpls;\nmpls domain mdom {{ label range static {{ start 10000; length 2000; }}; }};\n"
            'protocol device { scan time 2; }\nprotocol direct { ipv4; ipv6; interface "eth0", "svc"; }\n'
            "protocol kernel k4 { scan time 2; ipv4 { import none; export where source = RTS_BGP; }; }\nprotocol kernel k6 { scan time 2; ipv6 { import none; export where source = RTS_BGP; }; }\n"
            f"protocol static own4 {{ ipv4; route 198.18.{ci}.0/24 blackhole; }}\nprotocol static own6 {{ ipv6; route 2001:db8:c0{ci}::/48 blackhole; }}\n"
            f'protocol static ownv {{ vpn4 {{ table t_vpn4; }}; mpls {{ table t_mpls; label policy static; }}; route 65000:{ci} 10.{ci}.0.0/24 mpls 100{ci} via "lo" {{ bgp_ext_community.add((rt, 65000, 100)); }}; }}\n'
            f"filter exp4 {{ if net != 198.18.{ci}.0/24 then reject; bgp_next_hop = 10.231.{lan}.{ci}; accept; }}\n"
            f"filter exp6 {{ if net != 2001:db8:c0{ci}::/48 then reject; bgp_next_hop = 2001:db8:{lan}::{ci}; accept; }}\nfilter expv {{ if source != RTS_STATIC then reject; accept; }}\n")
    return head + "".join(
        f"protocol bgp {pn} {{ local 10.231.{lan}.{ci} as {ASN}; neighbor 10.231.{lan}.{rr} as {ASN}; direct; hold time 30; keepalive time 10; connect retry time 1; "
        f"connect delay time 0; error wait time 0, 0; graceful restart on; enable route refresh on; ipv4 {{ gateway direct; {'import none;' if m == 'reject' else 'import all;'} export filter exp4; }}; "
        f"ipv6 {{ gateway direct; {'import none;' if m == 'reject' else 'import all;'} export filter exp6; }}; vpn4 mpls {{ table t_vpn4; next hop self; {'import none;' if m == 'reject' else 'import all;'} export filter expv; }}; }}\n" for pn, rr, m in peers)


def client_missing(pfx, lan, cname, kind, cid):
    ctr, rem = f"{pfx}-{cname}", [x for _, _, x in CLIENTS if x != cid]
    w4, w6, wv = {f"198.18.{x}.0/24" for x in rem}, {f"2001:db8:c0{x}::/48" for x in rem}, {f"10.{x}.0.0/24" for x in rem}
    if kind == "frr":
        j4, j6, jv = (json.loads(sh(ctr, f"vtysh -c 'show bgp {af} json'")) for af in AFS)
        g4, g6 = w4 & set(j4.get("routes") or {}), w6 & set(j6.get("routes") or {})
        rds = (jv.get("routes") or {}).get("routeDistinguishers") or {}
        gv = {p for d in rds.values() if isinstance(d, dict) for p, ps in d.items() if p in wv and ps}
        nips = (f"10.231.{lan}.4", f"10.231.{lan}.5")
        has_new = (sum(1 for p in g4 if any(pa.get("peerId") in nips for pa in j4["routes"][p])), sum(1 for p in g6 if any(pa.get("peerId") in nips for pa in j6["routes"][p])),
                   sum(1 for d in rds.values() if isinstance(d, dict) for p, ps in d.items() if p in wv and any(pa.get("peerId") in nips for pa in ps)))
    else:
        t4, t6, tv = (sh(ctr, f"birdc -s /lab/bird.ctl show route table {t}") for t in ("master4", "master6", "t_vpn4"))
        g4, g6, gv = {p for p in w4 if p in t4}, {p for p in w6 if p in t6}, {p for p in wv if p in tv}
        n = sh(ctr, "birdc -s /lab/bird.ctl show route protocol rr_new1; birdc -s /lab/bird.ctl show route protocol rr_new2", check=False)
        nv = sh(ctr, "birdc -s /lab/bird.ctl show route table t_vpn4 protocol rr_new1; birdc -s /lab/bird.ctl show route table t_vpn4 protocol rr_new2", check=False)
        has_new = (sum(1 for p in w4 if p in n), sum(1 for p in w6 if p in n), sum(1 for p in wv if p in nv))
    return len(w4 - g4) + len(w6 - g6) + len(wv - gv), all(v == 3 for v in has_new)


def score_udp(pdir, t0, t1):
    time.sleep(0.15)
    sent, recv, last, cut = {}, {}, {}, t1 - 25_000_000
    for _, _, cid in CLIENTS:
        sb, rb = (pdir / f"s_{cid}.bin").read_bytes(), (pdir / f"r_{cid}.bin").read_bytes()
        for _, dst, fam, seq, ts in REC.iter_unpack(sb[: len(sb) // REC.size * REC.size]):
            if t0 <= ts < cut:
                sent.setdefault((cid, dst, fam), set()).add(seq)
                last[cid, dst, fam] = ts
        for _, src, fam, seq, ts in REC.iter_unpack(rb[: len(rb) // REC.size * REC.size]):
            if t0 <= ts <= t1 + 200_000_000: recv.setdefault((src, cid, fam), set()).add(seq)
    # A probe that stopped has nothing to lose, so every stream must send up to the end.
    ids = [c for _, _, c in CLIENTS]
    silent = [(a, b, f) for a in ids for b in ids for f in (4, 6)
              if a != b and last.get((a, b, f), 0) < cut - 1_000_000_000]
    if silent: raise AssertionError(f"probe streams stopped (source, destination, family): {silent}")
    return sum(len(seqs - recv.get(k, set())) for k, seqs in sent.items())


def run_combo(out_dir, bin_dir, pfx, lan, same_cid, inter, label, helpers):
    frr_mod, bird_mod, wait_for, BASE = helpers
    frr_img, bird_img, net, pdir = frr_mod.image("frr10.7"), bird_mod.image("bird2.20.1"), f"{pfx}-{label}", out_dir / label
    pdir.mkdir(parents=True, exist_ok=True)
    old_cid, new_cid, steps = f"10.231.{lan}.100", f"10.231.{lan}.{100 if same_cid else 200}", []
    bstate = {c: [True, "none"] for c, k, _ in CLIENTS if k == "bird"}
    with ExitStack() as stack:
        dkr("network", "create", "--internal", "--ipv6", "--subnet", f"10.231.{lan}.0/24", "--subnet", f"2001:db8:{lan}::/64", net)
        stack.callback(dkr, "network", "rm", net, check=False)
        def mk(name, img, n, caps=(), extra=()):
            dkr("run", "-d", "--init", "--name", name, "--network", net, "--ip", f"10.231.{lan}.{n}", "--ip6", f"2001:db8:{lan}::{n}", *[a for c in caps for a in ("--cap-add", c)], *extra, img, "sleep", "infinity")
            stack.callback(dkr, "rm", "-f", name, check=False)
        def start_frr(ctr, n, is_rr):
            cmd = ("" if is_rr else f"ip link add svc type dummy && ip link set svc up && ip addr add 198.18.{n}.1/24 dev svc && ip -6 addr add 2001:db8:c0{n}::1/48 dev svc && ") + "mkdir -p /etc/frr /run/frr; chown frr:frr /run/frr; : >/etc/frr/vtysh.conf"
            sh(ctr, cmd)
            dkr("exec", "-d", ctr, "sh", "-ec", "exec /usr/lib/frr/zebra -f /dev/null >/dev/null 2>&1")
            time.sleep(0.2)
            sh(ctr, "cat >/etc/frr/frr.conf", frr_cfg(lan, n, old_cid if is_rr else None, inter))
            dkr("exec", "-d", ctr, "sh", "-ec", f"exec /usr/lib/frr/bgpd {'-S ' if is_rr else ''}-f /etc/frr/frr.conf --limit-fds 1024 >/dev/null 2>&1")
        for n in (2, 3):
            mk(f"{net}-old{n}", frr_img, n, ("NET_ADMIN", "SYS_ADMIN"))
            start_frr(f"{net}-old{n}", n, True)
        for cn, kind, ci in CLIENTS:
            ctr = f"{net}-{cn}"
            if kind == "frr":
                mk(ctr, frr_img, ci, ("NET_ADMIN", "SYS_ADMIN"), ("-v", f"{pdir}:/work", "-v", f"{Path(__file__).resolve()}:/cutover.py:ro"))
                start_frr(ctr, ci, False)
            else:
                mk(ctr, bird_img, ci, ("NET_ADMIN",))
                sh(ctr, f"ip link add svc type dummy && ip link set svc up && ip addr add 198.18.{ci}.1/24 dev svc && ip -6 addr add 2001:db8:c0{ci}::1/48 dev svc && mkdir -p /lab")
                sh(ctr, "cat >/lab/bird.conf", bird_cfg(lan, ci, True, "none"))
                dkr("exec", "-d", ctr, "sh", "-ec", "exec bird -d -c /lab/bird.conf -s /lab/bird.ctl >/dev/null 2>&1")
                dkr("run", "-d", "--init", "--name", f"{ctr}-p", "--network", f"container:{ctr}", "-v", f"{pdir}:/work", "-v", f"{Path(__file__).resolve()}:/cutover.py:ro", BASE, "sleep", "infinity")
                stack.callback(dkr, "rm", "-f", f"{ctr}-p", check=False)
        wait_for(lambda: sum(client_missing(net, lan, cn, k, ci)[0] for cn, k, ci in CLIENTS) == 0, 30, 0.2, f"{label} base")
        for cn, k, ci in CLIENTS:
            dkr("exec", "-d", f"{net}-{cn}" if k == "frr" else f"{net}-{cn}-p", "sh", "-ec", f"exec python3 -B /cutover.py probe {ci} /work >/work/p{ci}.log 2>&1")
        wait_for(lambda: all((pdir / f"s_{ci}.bin").exists() and (pdir / f"s_{ci}.bin").stat().st_size > 0 for _, _, ci in CLIENTS), 10, 0.1, "probes")
        time.sleep(1.0)
        def step(name, fn):
            t0 = time.time_ns()
            fn()
            time.sleep(1.2)
            lost, miss = score_udp(pdir, t0, time.time_ns()), sum(client_missing(net, lan, cn, k, ci)[0] for cn, k, ci in CLIENTS)
            steps.append({"step": name, "lost": lost, "missing": miss})
            print(f"  [{label}] {name}: lost={lost} missing={miss}", flush=True)
            if lost or miss: raise AssertionError(f"{label} {name}: lost={lost} missing={miss}")
        def vty(cn, cmds): sh(f"{net}-{cn}", "vtysh " + " ".join(f"-c {shlex.quote(c)}" for c in cmds))
        def bset(cn, ci, old_up=None, new_mode=None):
            if old_up is not None: bstate[cn][0] = old_up
            if new_mode is not None: bstate[cn][1] = new_mode
            sh(f"{net}-{cn}", "cat >/lab/bird.conf", bird_cfg(lan, ci, *bstate[cn]))
            sh(f"{net}-{cn}", "birdc -s /lab/bird.ctl configure")
        w4, w6, wv = {f"198.18.{c}.0/24" for _, _, c in CLIENTS}, {f"2001:db8:c0{c}::/48" for _, _, c in CLIENTS}, {f"10.{c}.0.0/24" for _, _, c in CLIENTS}
        def add_new():
            for n in (4, 5):
                nm = f"{net}-new{n}"
                mk(nm, BASE, n, ("NET_ADMIN",), ("-e", "RUSTBGPD_ADDR=unix:///state/grpc.sock", "-v", f"{bin_dir}/rustbgpd:/usr/local/bin/rustbgpd:ro", "-v", f"{bin_dir}/rbgp:/usr/local/bin/rbgp:ro"))
                sh(nm, "mkdir -p -m700 /state /lab")
                sh(nm, "cat >/lab/r.toml", rbgp_cfg(lan, n, new_cid, inter))
                dkr("exec", "-d", nm, "sh", "-ec", "exec rustbgpd /lab/r.toml >/lab/log 2>&1")
                wait_for(lambda c=nm: sh(c, "rbgp health >/dev/null 2>&1 && echo OK || true", check=False).strip() == "OK", 15, 0.2, nm)
            for cn, k, ci in CLIENTS:
                if k == "frr":
                    cmds = ["conf t", f"router bgp {ASN}"] + [x for rr in (4, 5) for x in (f"neighbor 10.231.{lan}.{rr} remote-as {ASN}", f"neighbor 10.231.{lan}.{rr} timers connect 1")]
                    for af in AFS: cmds += [f"address-family {af}", *[x for rr in (4, 5) for x in (f"neighbor 10.231.{lan}.{rr} activate", *([f"neighbor 10.231.{lan}.{rr} route-map OUT6 out"] if af == "ipv6 unicast" else []), f"neighbor 10.231.{lan}.{rr} route-map REJECT_ALL in")], "exit-address-family"]
                    vty(cn, cmds)
                else: bset(cn, ci, new_mode="reject")
            wait_for(lambda: all(w4 <= {r["prefix"] for r in json.loads(sh(f"{net}-new{n}", "rbgp -j rib -a ipv4"))} and w6 <= {r["prefix"] for r in json.loads(sh(f"{net}-new{n}", "rbgp -j rib -a ipv6"))} and wv <= {r["prefix"] for r in json.loads(sh(f"{net}-new{n}", "rbgp -j rib vpn"))} for n in (4, 5)), 30, 0.2, "new RRs rx")
        step("baseline", lambda: time.sleep(0.5))
        step("step1a-add-new-reject", add_new)
        for cn, k, ci in CLIENTS:
            def accept(cn=cn, k=k, ci=ci):
                if k == "frr":
                    vty(cn, ["conf t", f"router bgp {ASN}"] + [x for af in AFS for x in (f"address-family {af}", *(f"no neighbor 10.231.{lan}.{rr} route-map REJECT_ALL in" for rr in (4, 5)), "exit-address-family")])
                    vty(cn, [f"clear bgp {af} 10.231.{lan}.{rr} soft in" for rr in (4, 5) for af in AFS])
                else: bset(cn, ci, new_mode="accept")
                wait_for(lambda: client_missing(net, lan, cn, k, ci)[1], 20, 0.2, f"{cn} from new")
            step(f"step1b-accept-{cn}", accept)
        for cn, k, ci in CLIENTS:
            step(f"step2-drop-old-{cn}", lambda cn=cn, k=k, ci=ci: vty(cn, ["conf t", f"router bgp {ASN}", f"neighbor 10.231.{lan}.2 shutdown", f"neighbor 10.231.{lan}.3 shutdown"]) if k == "frr" else bset(cn, ci, old_up=False))
        def restore_old():
            for cn, k, ci in CLIENTS: vty(cn, ["conf t", f"router bgp {ASN}", f"no neighbor 10.231.{lan}.2 shutdown", f"no neighbor 10.231.{lan}.3 shutdown"]) if k == "frr" else bset(cn, ci, old_up=True)
            wait_for(lambda: all(w4 <= set(json.loads(sh(f"{net}-old{n}", "vtysh -c 'show bgp ipv4 unicast json'")).get("routes") or {}) and w6 <= set(json.loads(sh(f"{net}-old{n}", "vtysh -c 'show bgp ipv6 unicast json'")).get("routes") or {}) and wv <= {p for d in ((json.loads(sh(f"{net}-old{n}", "vtysh -c 'show bgp ipv4 vpn json'")).get("routes") or {}).get("routeDistinguishers") or {}).values() if isinstance(d, dict) for p in d} for n in (2, 3)), 30, 0.2, "old RRs restored")
        step("rollback1-restore-old", restore_old)
        step("rollback2-disable-new", lambda: [sh(f"{net}-new{n}", f'rbgp neighbor 10.231.{lan}.{ci} disable --reason "rollback"') for n in (4, 5) for _, _, ci in CLIENTS])
    return {"combo": label, "same_cluster": same_cid, "inter_pair": inter, "steps": steps}


def main():
    if sys.argv[1:2] == ["probe"]:
        run_probe(int(sys.argv[2]), sys.argv[3])
        return
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here.parent / "older-neighbors"))
    import bird as bird_mod
    import frr as frr_mod
    from neighbors import wait_for
    from run import BASE, BIN
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin-dir", type=Path, default=BIN)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--prefix", default="rrc")
    ap.add_argument("--lan", type=int, default=146)
    args = ap.parse_args()
    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    helpers = (frr_mod, bird_mod, wait_for, BASE)
    results = [run_combo(out_dir, args.bin_dir.resolve(), f"{args.prefix}-{os.urandom(3).hex()}", args.lan, s, i, l, helpers) for s, i, l in COMBOS]
    (out_dir / "result.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"PASS: wrote {out_dir / 'result.json'}")


if __name__ == "__main__":
    main()
