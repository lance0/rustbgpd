"""CLI cases without the program name or global flags."""
from peers import address
from pathlib import Path


MRT = bytes.fromhex("00000000000d00020000002700000001200a000000000100000000000000144001010040020602010000fde9400304c0000201")
BMP = bytes.fromhex(
    "030000000604030000007e03000000000000000000000000000000000000000000007f6500010000fde8c000"
    "020100000000000000000000000000000000000000000000000000b39c40ffffffffffffffffffffffffffff"
    "ffff001d0104fde8005ac000020100ffffffffffffffffffffffffffffffff001d0104fde8005ac000020100"
    "030000006000005000000000000000000000000000000000000000007f6500010000fde8c000020100000000"
    "00000000ffffffffffffffffffffffffffffffff003002000000144001010040020602010000fde8400304c0"
    "000201200a000000030000004700005000000000000000000000000000000000000000007f6500010000fde8"
    "c00002010000000000000000ffffffffffffffffffffffffffffffff00170200000000")
POLICY = ("policy p0 {\n    term permit {\n        accept\n    }\n}\n\n"
          "test permit-all {\n    route { prefix 10.0.0.0/32 }\n    expect p0 == accept\n}\n")
BIRD = ("router id 192.0.2.10;\nprotocol bgp edge {\n"
        "  local 192.0.2.10 as 65000;\n  neighbor 127.101.0.1 as 65001;\n  ipv4;\n}\n")
SNAP = ('{"generation":1,"record":"header","schema":"rbgp-ribsnap/2",'
        '"source":"commands-at-size"}\n{"record":"route","peer":"127.101.0.2",'
        '"peer_asn":65002,"prefix":"10.0.0.0/32","origin":0,"as_path":[65001],'
        '"next_hop":"192.0.2.1","local_pref":100}\n{"record":"trailer","routes":1}\n')


def prepare(role):
    Path("policy.rpol").write_text(POLICY)
    Path("bird.conf").write_text(BIRD)
    for side in ('a', 'b'):
        Path(f"snap_{side}.ndjson").write_text(SNAP.replace('65002', '65000') if role == 'rr' else SNAP)
    Path("mrt.bin").write_bytes(MRT)
    Path("bmp.bin").write_bytes(BMP)


def commands():
    n1, n2, n4, n5 = map(address, (1, 2, 4, 5))
    p, c, rd = "10.0.0.0/32", "64512:42", "65000:1"
    esi = "00:01:02:03:04:05:06:07:08:09"
    yield from (f"rib advertised {n2} {arg}".strip() for arg in
                ("", "--count", "--limit 100", f"--prefix {p}", f"--community {c} --limit 100"))
    yield from (
        "evpn vrfs tenant-blue", "evpn explain mac-ip --rd 65000:1 --mac 02:00:00:00:00:01",
        "global", "health", "health --liveness", "metrics",
        "man", "top --interval 1", "doctor --output doctor-base.tar.gz", "doctor --pre-upgrade config.toml --output doctor-pre.tar.gz",
        "completions bash", "completions zsh", "completions fish", "completions powershell",
        "completions elvish", "config status", "config last-reload", "config history",
        "config effective", "config diff config.toml", "config diff --history 1", "config plan config.toml",
        "config import bird.conf --format bird --out imported.toml", "neighbor", "neighbor --wide", f"neighbor {n1}",
        f"neighbor {n2}", f"neighbor {n1} --compare {n2}", "neighbor prefix-limits", f"neighbor {n1} prefix-limits",
        "neighbor prefix-limits --clients-yml", "bfd", f"bfd show {n1}", "rpki caches",
        "rpki aspa 65000", 'rpki verify-path "65001 65000" --neighbor-asn 65001 --role none',
        "rpki validate 10.0.0.0/32 65001", "rpki list", "rpki list 10.0.0.0/32 --below --origin-asn 65001",
    )
    yield from (
        "rib", "rib --limit 100", f"rib --prefix {p}", f"rib --prefix {p} --longer",
        f"rib --prefix {p} --explain", f"rib --prefix {p} --explain --explain-peer {n1}", f"rib --community {c}", f"rib --community {c} --limit 100",
        "rib --family ipv4_unicast", "rib --count", f"rib --prefix {p} --count", "rib --age",
        f"rib lookup {p}", f"rib received {n1}", f"rib received {n1} --limit 100", f"rib received {n1} --prefix {p} --limit 100",
        f"rib received {n1} --community {c} --limit 100", f"rib received {n1} --family ipv4_unicast --limit 100", f"rib received {n1} --count", f"rib received {n1} --age --limit 100",
        f"rib received {n1} --pre-policy --limit 100", f"rib received {n1} --rejected", f"rib received {n2} --limit 100", f"rib advertised {n1}",
        f"rib advertised {n1} --limit 100", f"rib advertised {n1} --prefix {p} --limit 100", f"rib advertised {n1} --community {c} --limit 100", f"rib advertised {n1} --family ipv4_unicast --limit 100",
        f"rib advertised {n1} --count", f"rib advertised {n1} --age --limit 100", f"rib advertised {n1} --prefix {p} --explain", f"rib advertised {n1} --prefix {p} --explain --rd {rd}",
        f"rib advertised {n4} --prefix {p} --explain", "rib blackholes", "rib fib", "rib fib --limit 100",
        f"rib fib --prefix {p} --limit 100", "rib fib --state installed --limit 100", f"rib fib --neighbor {n1} --limit 100", "rib bgpls",
        f"rib bgpls --family linkstate --neighbor {n1}", "rib bgpls --family linkstate_vpn --nlri-type 2", "rib vpn", "rib vpn --family l3vpn_ipv4_unicast",
        f"rib vpn --family l3vpn_ipv4_unicast --neighbor {n1}", "rib vpn --limit 100", f"rib vpn --family l3vpn_ipv4_unicast --rd {rd} --limit 100", f"rib vpn --family l3vpn_ipv4_unicast --prefix {p} --rd {rd} --longer --limit 100",
        f"rib vpn received {n1} --limit 100", f"rib vpn received {n1} --family l3vpn_ipv4_unicast --rd {rd} --limit 100", f"rib vpn advertised {n5} --limit 100", f"rib vpn advertised {n5} --family l3vpn_ipv4_unicast --limit 100",
        "rib labeled", "rib labeled --family ipv4_labeled_unicast", "rib labeled --limit 100", f"rib labeled --family ipv4_labeled_unicast --prefix {p} --limit 100",
        f"rib labeled received {n1} --limit 100", f"rib labeled advertised {n1} --limit 100", "rib rtc", "rib rtc --limit 100",
        f"rib rtc --neighbor {n1} --limit 100", "rib rtc --route-target RT:65000:1 --limit 100", "rib rtc --origin-as 65000 --limit 100", f"rib rtc received {n1} --limit 100",
        f"rib rtc advertised {n1} --limit 100",
    )
    yield from (
        "flowspec", "flowspec --family ipv4_flowspec", "flowspec --family l3vpn_ipv4_flowspec", f"flowspec received {n1} --family ipv4_flowspec",
        f"flowspec advertised {n5} --family ipv4_flowspec", f"flowspec received {n1} --family l3vpn_ipv4_flowspec", f"flowspec advertised {n5} --family l3vpn_ipv4_flowspec", "topology nodes",
        "topology links", "orr", "diff snapshots snap_a.ndjson snap_b.ndjson", "diff advertised --against snap_a.ndjson",
        f"diff advertised --against snap_a.ndjson --neighbor {n1} --family ipv4_unicast", f"diff snapshot from-mrt mrt.bin --view adj-rib-out-capture --neighbor {n1} --neighbor-asn 65000", f"diff snapshot from-bmp bmp.bin --neighbor {n1}", "evpn",
        "evpn --route-type 2", f"evpn --neighbor {n1}", f"evpn --rd {rd}", f"evpn --route-type 2 --neighbor {n1} --rd {rd}",
        "evpn best --limit 100", f"evpn best --route-type 2 --rd {rd} --neighbor {n1} --limit 100", "evpn best --mac 00:11:22:33:44:55 --vni 100 --limit 100", f"evpn received {n1} --limit 100",
        f"evpn received {n1} --route-type 2 --rd {rd} --limit 100", f"evpn advertised {n5} --limit 100", f"evpn advertised {n5} --route-type 2 --rd {rd} --limit 100", f"evpn explain mac-ip --rd {rd} --mac 00:11:22:33:44:55 --ip 10.0.0.0 --advertised-to {n5}",
        f"evpn explain mac-ip --rd {rd} --mac 00:11:22:33:44:55", f"evpn explain imet --rd {rd} --originator-ip 192.0.2.1 --received-from {n1}", f"evpn explain es --rd {rd} --esi {esi} --originator-ip 192.0.2.1", f"evpn explain ip-prefix --rd {rd} --prefix {p} --received-from {n1}",
        f"evpn explain ead-per-es --rd {rd} --esi {esi}", f"evpn explain ead-per-evi --rd {rd} --esi {esi} --ethernet-tag 1", f"evpn explain smet --rd {rd} --source 192.0.2.1 --group 239.1.1.1 --originator-ip 192.0.2.1", "evpn es list",
        f"evpn es list {esi}", "evpn duplicate-mac-quarantines", "evpn runtime", "evpn instances",
        "evpn nexthops", "evpn managed-netdevs", "evpn vrfs", "evpn diagnose",
    )
    yield from (
        "policy list", "policy get p0", "policy get p1", "policy chain show",
        f"policy chain show --neighbor {n1}", "policy stats --direction both", f"policy stats --direction export --neighbor {n1}", "policy stats --direction import --allow-partial",
        f"policy explain --neighbor {n1} --prefix {p} --direction export", f"policy explain --neighbor {n1} --prefix {p} --direction import", "policy conditional-advertisements", "policy check policy.rpol",
        "policy check policy.rpol --coverage", "policy check policy.rpol --list-deps", "policy check policy.rpol --fail-on-empty --coverage-min 100 --coverage-matched-min 100 --deny-lints=unreachable-term", "policy fmt --check policy.rpol",
        f"policy test policy.rpol --policy p0 --direction export --neighbor {n1} --limit 100", f"policy test policy.rpol --policy p0 --direction export --neighbor {n1} --all", f"policy test policy.rpol --policy p0 --direction import --neighbor {n1} --limit 100", f"policy compare policy.rpol --neighbor {n1} --policy p0 --replace p0 --direction export --limit 100",
        f"policy compare policy.rpol --neighbor {n1} --policy p0 --direction import --all", "neighbor-set list", "neighbor-set get n", "peer-group list",
        "peer-group get g", "dynamic-neighbor list", "fib-table list",
    )
    yield from (
        "events", "events --limit 100", "events --all", f"events --neighbor {n1} --prefix {p} --family ipv4_unicast --limit 100",
        "events sessions", "events sessions --limit 100", "events sessions --all", f"events sessions --neighbor {n1} --type established,lost --limit 100",
        "events policy", "events policy --all", f"events policy --neighbor {n1} --type policy_changed --limit 100", "events evpn",
        "events evpn --all", f"events evpn --neighbor {n1} --route-type 2 --rd {rd} --type evpn_added,evpn_best_changed --limit 100", "events watch", "events watch --backfill 50",
        f"events watch --category route --neighbor {n1} --prefix {p} --family ipv4_unicast --type added,best_changed --backfill 10", f"events watch --category session --neighbor {n1} --type session_established,session_lost", "events watch --category policy --type policy_changed", "events watch --category evpn --type evpn_added,evpn_best_changed",
        "events watch --category bfd --type bfd_up,bfd_down,bfd_state_changed", "events watch --category dataplane --type dataplane_route_installed,dataplane_route_withdrawn", "watch", f"watch {n1}",
        f"watch {n1} --family ipv4_unicast", "watch --family ipv4_unicast",
    )
