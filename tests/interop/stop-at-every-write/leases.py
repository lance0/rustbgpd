"""Process-local leases and revisions across SIGHUP and restart (ADR-0141/0144)."""
import grpc
import rustbgpd_pb2 as pb
from transactions import reload_config

CASES = ('leases',)
OWNER, REV, GUARDED = 'scrub', 7, 'guarded:scrub'
KEY = [pb.FlowSpecComponent(type=1, prefix='203.0.113.0/24')]
V4FS = pb.ADDRESS_FAMILY_IPV4_FLOWSPEC


def request(rev, win, rate=0.0):
    action = pb.FlowSpecAction(traffic_rate=pb.FlowSpecTrafficRate(rate=rate))
    rule = pb.AddFlowSpecRequest(afi_safi=V4FS, components=KEY, actions=[action])
    return pb.AddGuardedFlowSpecRequest(rule=rule, lease=pb.InjectionLease(owner=OWNER, lease_seconds=120),
                                        window=win, admission_revision=rev)


def window(inj):
    return inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner=OWNER, window_seconds=120)).window


def add_plain(inj):
    path = pb.AddPathRequest(prefix='198.51.100.0', prefix_length=24, next_hop='192.0.2.2', path_id=1)
    lease = pb.InjectionLease(owner='plain', lease_seconds=120)
    return inj.AddLeasedPath(pb.AddLeasedPathRequest(path=path, lease=lease)).generation


def refused(fn, req):
    try:
        fn(req)
    except grpc.RpcError as error:
        assert error.code() == grpc.StatusCode.FAILED_PRECONDITION, error
    else:
        raise AssertionError('RPC unexpectedly succeeded')


def local_rules(d):
    req = pb.ListFlowSpecRequest(afi_safi=V4FS, received_peer_address='0.0.0.0', page_size=1000)
    return [row.route for row in d.service('Rib').ListFlowSpecRoutes(req).received_routes]


def leases(d, owner=GUARDED):
    return d.service('Injection').ListInjectionLeases(pb.ListInjectionLeasesRequest(owner=owner)).leases


def incarnation(d):
    return d.service('Control').CheckLiveness(pb.CheckLivenessRequest()).incarnation


def setup(d):
    d.start()
    d.inc = incarnation(d)
    assert d.inc
    inj = d.service('Injection')
    d.window = window(inj)
    response = inj.AddGuardedFlowSpec(request(REV, d.window))
    assert response.result.outcome == 1
    d.gen = response.generation
    d.plain = add_plain(inj)
    live(d)


def act(d):
    reload_config(d)


def live(d):
    assert incarnation(d) == d.gen.incarnation == d.inc
    row, = local_rules(d)
    assert (row.injection_owner, row.admission_revision) == (GUARDED, REV)
    assert row.lease_generation == leases(d)[0].generation == d.gen
    assert leases(d, 'plain')[0].generation == d.plain


def check(d):
    inj, inc = d.service('Injection'), incarnation(d)
    assert inc and inc != d.inc and not local_rules(d) and not leases(d) and not leases(d, 'plain')
    win = window(inj)
    refused(inj.AddGuardedFlowSpec, request(REV + 1, d.window))
    assert not leases(d), 'refusal created a lease'
    response = inj.AddGuardedFlowSpec(request(REV + 1, win))
    gen = response.generation
    assert response.result.outcome == 1 and gen.incarnation == inc
    refused(inj.RenewGuardedLease, pb.RenewGuardedLeaseRequest(owner=OWNER, generation=d.gen, lease_seconds=60, window=win))
    row, = local_rules(d)
    assert (row.injection_owner, row.admission_revision, row.lease_generation) == (GUARDED, REV + 1, gen)
    page = inj.ListLeasedKeys(pb.ListLeasedKeysRequest(owner=GUARDED))
    assert len(page.keys) == 1 and page.keys[0].admission_revision == REV + 1 and page.generation == gen
    other = add_plain(inj)
    assert other.incarnation == inc and other.sequence > gen.sequence
    refused(inj.RenewLease, pb.RenewLeaseRequest(owner='plain', generation=d.plain, lease_seconds=60))
    refused(inj.AddGuardedFlowSpec, request(REV, win))
    refused(inj.AddGuardedFlowSpec, request(REV + 1, win, 1.0))
    assert inj.AddGuardedFlowSpec(request(REV + 1, win)).result.outcome == 3
    delete = pb.DeleteGuardedFlowSpecRequest(afi_safi=V4FS, components=KEY, owner=OWNER, admission_revision=REV)
    refused(inj.DeleteGuardedFlowSpec, delete)
    delete.admission_revision = REV + 1
    assert inj.DeleteGuardedFlowSpec(delete).outcome == 1 and not local_rules(d)
