"""Per-client best on a transparent route server (RFC 7947 §2.3.2, RFC 9234 §5)."""

from random import Random

from histories import ASNS, ROUTER, transport6
from known import canonical
from lifecycle import TAG
from sessions import SessionRun

DAEMONS = ("rust", "bird2", "bird3")
RS = 65000
DENIED = 64512 << 16 | 701
# c and y are lateral peers. The other four speakers are RS clients. x and z
# share an export policy, but control communities can give them different paths.
PEERS = "cy"
FILTERED = "xz"


def _otc(asn):
    return [0xC0, 35, f"{asn:08x}"]


def _allowed(attrs, name, deny):
    target = ASNS[name]
    std = attrs.get("comm", ())
    large = attrs.get("large", ())
    if (name in FILTERED and DENIED in std) or (deny and TAG in std):
        return False
    # A specific veto wins even over an explicit exception to announce-to-none.
    if target in std or [RS, 0, target] in large:
        return False
    if RS in std or [RS, 0, 0] in large:
        return (RS << 16 | target) in std or [RS, 1, target] in large
    return True


def _export(attrs, source):
    result = attrs.copy()
    for key, values in (
        ("comm", [c for c in attrs.get("comm", ()) if c >> 16 not in (0, RS)]),
        ("large", [c for c in attrs.get("large", ()) if c[0] != RS or c[1] not in (0, 1)]),
    ):
        if values:
            result[key] = values
        else:
            result.pop(key, None)
    # A Peer marks on ingress if missing. Clean RS-client routes receive
    # the server's ASN on egress both to RS clients and to the lateral Peer.
    if "unknown" not in result:
        result["unknown"] = [_otc(ASNS[source] if source in PEERS else RS)]
    return canonical(result)


class Lab(SessionRun):
    def configure(self, s):
        s.families = {"v4", "v6"}
        s.asn = ASNS[s.name]
        s.role_code = 4 if s.name in PEERS else 2

    async def connect(self, s, **options):
        await super().connect(s, **options)
        role = 4 if s.name in PEERS else 1
        if s.caps["role"] != role:
            raise ValueError(f"{s.daemon}:{s.name} expected Role {role}, got {s.caps['role']}")

    def candidates(self, ss, name):
        for source, routes in self.routes.items():
            # GR is disabled: b's saved input is replayed only at reconnect.
            if not ss[source].pump:
                continue
            for (family, key, _), attrs in routes.items():
                otc = next((a for a in attrs.get("unknown", ()) if a[1] == 35), None)
                if source in PEERS:
                    # A mismatch replaces the old route with nothing. Even a
                    # matching or implicitly marked route cannot go to y.
                    if name in PEERS or (otc and otc[2] != _otc(ASNS[source])[2]):
                        continue
                elif otc:
                    continue  # A route from an RS client must be unmarked.
                yield (family, key), source, attrs, _allowed(attrs, name, self.deny)

    def expected(self, ss, name):
        best = {}
        for route, source, attrs, allowed in self.candidates(ss, name):
            if not allowed:
                continue
            # All paths have equal preference. Each source uses a distinct
            # ORIGIN so even random length ties need no vendor tie-breaks.
            rank = len(attrs["path"]), attrs["origin"]
            if route not in best or rank < best[route][0]:
                best[route] = rank, source, attrs
        return {k: [_export(attrs, src)] for k, (_, src, attrs) in best.items()}

    def secondary_replay(self, name, family, key, received):
        # Require a complete eligible alternate, not just another path to this prefix.
        return any(
            route == (family, key) and allowed and received == [_export(attrs, source)]
            for route, source, attrs, allowed in self.candidates(self.sessions["bird3"], name)
        )

    async def step_event(self, event):
        if event[0] == "policy":
            # Only destinations with alternatives when the export filter
            # was reloaded, including rejected candidates.
            seen = set()
            for routes in self.routes.values():
                self.reload_keys.update(seen.intersection(routes))
                seen.update(routes)
        await super().step_event(event)

    def history(self, seed):
        self.reload_keys = set()
        r = Random(seed)
        peers = self.settings["peers"]
        tag = r.randrange(1, 225)
        f, g = r.sample(("v4", "v6"), 2)
        x, y, z = (ASNS[n] for n in "xyz")
        events = []

        def change(p, family, i, length=1, *, comm=(), large=(), otc=None):
            key = f"10.{tag}.{i}.0/24" if family == "v4" else f"2001:db8:{tag:x}:{i:x}::/64"
            route = [[key, 0]]
            if not length:
                return ["change", p, family, [], route, {}]
            attrs = dict(
                nh=peers[p] if family == "v4" else transport6(peers[p]),
                path=[ASNS[p]] * length + [64496],
                origin="abc".index(p),
            )
            if comm:
                attrs["comm"] = list(comm)
            if large:
                attrs["large"] = list(large)
            if otc is not None:
                attrs["unknown"] = [_otc(otc)]
            return ["change", p, family, route, [], attrs]

        # The global winner stays put while x goes b -> c -> absent -> b.
        events.extend([
            change("a", f, 1, comm=[DENIED]),
            change("b", f, 1, 2, comm=[TAG]),
            change("c", f, 1, 3),
            change("b", f, 1, 0),
            change("c", f, 1, 0),
            change("b", f, 1, 2, comm=[TAG]),
            # x gets b, y gets a, late z needs the third candidate c.
            change("c", g, 2, 3, otc=ASNS["c"]),
            change("a", g, 2, comm=[RS], large=[[RS, 1, y]]),
            change("b", g, 2, 2, large=[[RS, 0, z], [RS, 42, tag]]),
            # A marked winner for x and z, a clean alternate for y.
            change("a", f, 3, 2, comm=[TAG]),
            change("c", f, 3),
            ["join", "z"],
            change("a", f, 3, 0),
            change("a", f, 3, 2, otc=ASNS["a"]),
            change("a", f, 3, 2, comm=[TAG]),
            change("c", f, 3, otc=64496),
            change("c", f, 3, otc=ASNS["c"]),
            # Retag without changing rank; mix standard and large controls.
            change("a", g, 2, comm=[RS << 16 | x], large=[[RS, 0, 0]]),
            change("a", g, 2, comm=[RS << 16 | x, x], large=[[RS, 0, 0]]),
            change("b", g, 2, 2, comm=[x], large=[[RS, 42, tag]]),
            change("a", g, 2, comm=[RS, RS << 16 | y]),
            # Rejected replacement from an RS client, then recovery.
            change("b", g, 4, 2),
            change("a", g, 4),
            change("a", g, 4, otc=64496),
            change("a", g, 4),
        ])

        def churn():
            p = r.choice("abc")
            family, i = r.choice(((f, 1), (g, 2), (f, 3), (g, 4)))
            target = r.choice((x, y, z))
            controls = r.choice((
                {}, {"comm": [DENIED]}, {"comm": [TAG]}, {"comm": [target]},
                {"large": [[RS, 0, target]]},
                {"comm": [RS], "large": [[RS, 1, target]]},
                {"comm": [RS << 16 | target], "large": [[RS, 0, 0]]},
                {"otc": r.choice((ASNS[p], 64496))},
            ))
            return change(p, family, i, r.randrange(5), **controls)

        self.scenario = "tables"
        if self.settings["sessions"]:
            self.scenario = ("departure", "return", "pause", "reload")[seed % 4]
            if self.scenario == "departure":
                events.extend([["down", "b"], change("c", f, 1, 3), ["up", "b"]])
            elif self.scenario == "reload":
                events.extend([["policy", True], change("c", f, 1, 3), churn(), ["policy", False]])
            else:
                observer = r.choice("xz")
                updates = [change("c", f, 1, 3), change("b", f, 1, 0), churn()]
                if self.scenario == "pause":
                    events.append(["pause", observer, updates])
                else:
                    events.extend([["down", observer], *updates, ["up", observer]])

        events.extend(churn() for _ in range(r.randrange(4, 14)))
        events.extend([["refresh", "x", f], ["refresh", "y", g], ["refresh", "z", g]])
        while len(events) < 59:
            events.append(churn())
        # Keep a visible route at the final checkpoint even if churn removed
        # the last eligible path for one of the observers.
        events.append(change("a", g, 4))
        return events


def _rust(addr, peers, deny):
    parts = [f'''[global]
asn = {RS}
router_id = "{ROUTER}"
listen_addresses = ["{addr}"]
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd"
ebgp_requires_policy = true
fast_external_failover = false

[global.telemetry]
log_format = "text"

[policy.definitions.accept-all]
default_action = "permit"

[peer_groups.members]
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
graceful_restart = false
route_server_client = true
per_client_best = true
rs_control_communities = true
import_policy_chain = ["accept-all"]''']
    for policy in ("filtered", "regular"):
        parts.append(f'[policy.definitions.{policy}]\ndefault_action = "permit"')
        blocked = ['"64512:701"'] if policy == "filtered" else []
        if deny:
            blocked.append('"64512:700"')
        if blocked:
            parts.append(f'''[[policy.definitions.{policy}.statements]]
match_community = [{", ".join(blocked)}]
action = "deny"''')
    for name, ip in peers.items():
        parts.append(f'''[[neighbors]]
address = "{ip}"
remote_asn = {ASNS[name]}
peer_group = "members"
role = "{"peer" if name in PEERS else "route_server"}"
strict_role = true
export_policy_chain = ["{"filtered" if name in FILTERED else "regular"}"]''')
    return "\n\n".join(parts) + "\n"


def _bird(daemon, addr, peers, deny):
    parts = [f"log stderr all;\nrouter id {ROUTER};\nprotocol device {{ }}\n"]
    settle = ""
    if daemon == "bird3":
        settle = "export settle time 1 ms 1 ms; route refresh export settle time 1 ms 1 ms;"
    for family in (4, 6):
        parts.append(f"ipv{family} table master{family} {{ sorted on; {settle} }};\n")
    # secondary requires sorted tables, which preclude recursive IPv6 lookup.
    # Both next-hop families are on the speaker's directly attached link.
    parts.append(f'''template bgp member {{
  local {addr} port 179 as {RS};
  direct;
  interface "eth0";
  onlink on;
  passive on;
  hold time 90;
  connect retry time 1;
  connect delay time 0;
  error wait time 0, 0;
  graceful restart off;
  rs client on;
  require roles on;
  interpret communities off;
}}
''')
    for name, ip in peers.items():
        target = ASNS[name]
        parts.append(f"filter send_{name} {{\n")
        if name in FILTERED:
            parts.append("  if (64512, 701) ~ bgp_community then reject;\n")
        if deny:
            parts.append("  if (64512, 700) ~ bgp_community then reject;\n")
        parts.append(f'''  if (0, {target}) ~ bgp_community || ({RS}, 0, {target}) ~ bgp_large_community then reject;
  if ((0, {RS}) ~ bgp_community || ({RS}, 0, 0) ~ bgp_large_community) &&
     ({RS}, {target}) !~ bgp_community && ({RS}, 1, {target}) !~ bgp_large_community then reject;
  bgp_community.delete([(0, *), ({RS}, *)]);
  bgp_large_community.delete([({RS}, 0..1, *)]);
  accept;
}}
protocol bgp peer_{name} from member {{
  neighbor {ip} as {target};
  local role {"peer" if name in PEERS else "rs_server"};
''')
        for family in (4, 6):
            parts.append(f'''  ipv{family} {{
    import all;
    export filter send_{name};
    next hop keep on;
    secondary on;
  }};
''')
        parts.append("}\n")
    return "".join(parts)


def render(daemon, role, addr, peers, *, sessions=False, deny=False):
    if daemon == "rust":
        return _rust(addr, peers, deny)
    if daemon in ("bird2", "bird3"):
        return _bird(daemon, addr, peers, deny)
    raise ValueError(f"unsupported {role} daemon: {daemon}")
