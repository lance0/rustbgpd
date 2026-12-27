"""Configuration reference: validate ranges without applying restart-only changes."""
import tomllib

from google.protobuf.field_mask_pb2 import FieldMask
from lab import Lab, config, pb, refused, until

PEER = '[[neighbors]]\naddress="192.0.2.2"\nremote_asn=65001\n'
BFD = '[[bfd_profiles]]\nname="edge"\n'
FIB = '[[fib_tables]]\nname="edge"\ntable_id=101\nmetric=1\n'
RTR = '[[rpki.cache_servers]]\naddress="127.0.0.1:3323"\n'
U32 = 2**32 - 1


def case_ranges():
    with Lab(config()) as d, d.unchanged():
        for section, key, low, high, zero in [
            (PEER, 'hold_time', 3, 65535, True),
            (PEER+'hold_time=65535\n', 'min_hold_time', 3, 65535, False),
            (PEER, 'send_hold_time', 91, U32, True),
            (PEER, 'tcp_mss', 88, 32767, False),
            (PEER+'graceful_restart=true\n', 'gr_restart_time', 1, 4095, False),
            (PEER, 'gr_peer_restart_time_max', 1, 4095, False),
            (PEER, 'gr_stale_routes_time', 1, 3600, False),
            (PEER+'graceful_restart=true\n', 'gr_eor_grace_time', 1, 120, True),
            (PEER, 'llgr_stale_time', 1, 16777215, True),
            (BFD, 'min_tx_interval', 100, 4294967, False),
            (BFD, 'min_rx_interval', 100, 4294967, False),
            (BFD, 'multiplier', 2, 255, False),
            (FIB, 'maximum_paths', 1, 256, False),
            (FIB, 'maximum_paths_ebgp', 1, 256, False),
            (FIB, 'maximum_paths_ibgp', 1, 256, False),
            (FIB, 'max_routes', 1, U32, False),
            (FIB.split('metric')[0], 'metric', 1, U32, False),
            (RTR+'refresh_interval=1\nretry_interval=1\n', 'max_expire_interval', 2, 172800, False),
            ('[rpki]\nmax_records_total=3\n', 'max_records_per_cache', 1, 3, False),
            ('', 'dynamic_neighbor_limit', 1, U32, False),
            ('', 'max_as_path_length', 1, 65535, True),
        ]:
            print(key)
            for n in [*sorted({0, 1, low-1, low, high-1, high, high+1}), low]:
                setting = f'{key}={n}'
                text = config(section+setting) if section else config(global_=setting)
                if low <= n <= high or (zero and n == 0):
                    # Restart-only differences are valid plans but not live commits.
                    assert d.plan(text).runtime_snapshot_token
                else:
                    with refused('INVALID_ARGUMENT', key):
                        d.plan(text)


def case_hold():
    address = '192.0.2.2'
    bad = config(PEER+'hold_time=2')
    good = config(PEER+'hold_time=3')
    with Lab(config()) as d:
        service = d.service('Neighbor')
        def add(n):
            peer = pb.NeighborConfig(address=address, remote_asn=65001, hold_time=n)
            service.AddNeighbor(pb.AddNeighborRequest(intent=pb.NeighborCreateIntent(
                config=peer, override_mask=FieldMask())))

        def check_and_remove():
            assert tomllib.loads(d.effective())['neighbors'][0]['hold_time'] == 3
            service.DeleteNeighbor(pb.DeleteNeighborRequest(address=address))
            assert not tomllib.loads(d.effective()).get('neighbors')

        with d.unchanged(), refused('INVALID_ARGUMENT', 'hold_time'):
            add(2)
        add(3)
        check_and_remove()
        cli = ('neighbor', address, 'add', '--remote-asn', '65001', '--hold-time')
        with d.unchanged():
            assert 'hold_time' in d.cli(*cli, '2', ok=False)
        d.cli(*cli, '3')
        check_and_remove()
        with d.unchanged(), refused('INVALID_ARGUMENT', 'hold_time'):
            d.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(
                candidate_toml=bad, expected_runtime_snapshot_token=d.plan(good).runtime_snapshot_token))
        d.apply(good)
        check_and_remove()
        before = d.effective()
        record = d.reload(bad)
        assert record.outcome == 'rejected_no_effect' and 'hold_time' in record.failure_detail, record
        assert d.effective() == before and d.file.read_text() == bad
        assert record.failure_bucket == 'parse.preflight', record
        assert 'rejected_no_effect' in d.doctor()
        assert 'bgp_sighup_reload_outcomes_total{outcome="rejected_no_effect"} 1' in d.metrics()
        assert d.reload(good).outcome == 'complete'
        assert 'rejected_no_effect' not in d.doctor()
        check_and_remove()


def case_group_names():
    with Lab(config()) as d:
        groups = d.service('PeerGroup')
        for n in (1023, 1024, 1025, 1024):
            name = 'é' * 511 + 'x' * (n - 1022)
            req = pb.SetPeerGroupRequest(name=name, definition=pb.PeerGroupDefinition(hold_time=30))
            if n > 1024:
                with d.unchanged(), refused('INVALID_ARGUMENT', '1024'):
                    groups.SetPeerGroup(req)
                with refused('INVALID_ARGUMENT', '1024'):
                    d.plan(config(f'[peer_groups."{name}"]'))
            else:
                groups.SetPeerGroup(req)
                assert name in tomllib.loads(d.effective())['peer_groups']
                groups.DeletePeerGroup(pb.DeletePeerGroupRequest(name=name))


def case_send_max():
    from neighbors import connect, metric, ready
    peers = {f'127.0.0.{n+2}': n for n in (0, 1, 2)}
    text = ''.join(f'[[neighbors]]\naddress="{addr}"\nremote_asn=65001\n'
                   f'add_path={{send=true, send_max={n}}}\nmax_prefixes_out_ipv4_unicast=1\n'
                   for addr, n in peers.items())
    with Lab(config(text, global_='ebgp_requires_policy=false')) as d:
        sessions = [connect(addr, add=True) for addr in peers]
        for addr in peers:
            ready(d, addr)
        inj, rib = d.service('Injection'), d.service('Rib')
        for path, count in ((1, 1), (2, 2), (3, 3), (-1, 2), (-2, 1), (-3, 0), (1, 1)):
            key = dict(prefix='198.51.100.0', prefix_length=24, path_id=abs(path))
            if path < 0:
                inj.DeletePath(pb.DeletePathRequest(**key))
            else:
                inj.AddPath(pb.AddPathRequest(**key, next_hop=f'192.0.2.{path}'))
            for addr, maximum in peers.items():
                req = pb.ListRoutesRequest(neighbor_address=addr)
                expected = min(count, maximum or count)
                until(lambda q=req, n=expected: rib.ListAdvertisedRoutes(q).total_count == n)
        # Three path IDs shared one prefix slot. A second prefix needs its own.
        inj.AddPath(pb.AddPathRequest(prefix='203.0.113.0', prefix_length=24, next_hop='192.0.2.8'))
        labels = dict(peer='127.0.0.2', family='ipv4_unicast')
        until(lambda: metric(d, 'bgp_outbound_prefix_blocking', **labels) == 1)
        assert metric(d, 'bgp_outbound_prefix_usage', **labels) == 1
        inj.DeletePath(pb.DeletePathRequest(**key))
        until(lambda: metric(d, 'bgp_outbound_prefix_blocking', **labels) == 0)
        req = pb.ListRoutesRequest(neighbor_address=labels['peer'])
        assert [r.prefix for r in rib.ListAdvertisedRoutes(req).routes] == ['203.0.113.0']
        for session in sessions:
            session.close()


def case_history():
    with Lab(config()) as d:
        def rows():
            return [r.sha256 for r in d.cfg.ListConfigHistory(pb.ListConfigHistoryRequest()).entries]
        previous = until(rows)
        for n in range(3, 25):
            d.apply(config(PEER+f'hold_time={n}'))
            current = until(lambda old=previous: r if (r := rows()) != old else None)
            assert current[0] not in previous and current[1:] == previous[:19], current
            previous = current
        assert len(previous) == 20
