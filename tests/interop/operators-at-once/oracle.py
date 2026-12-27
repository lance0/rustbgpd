"""State projections from the API, configuration, reload matrix, gNMI and
operations references, the settlement watchdog and ADRs 0076 and 0141.

All candidates use the initial plan. Only .11's description and policy and
.14's presence vary. Neither drain (.12) nor disable (.13) edits the file.
"""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Config:
    desc: str = 'base'
    present: bool = True
    deny: bool = False


@dataclass(frozen=True)
class Call:
    op: str
    arg: str = ''
    start: int = 0
    end: int = 0
    code: str = 'OK'
    value: object = None
    outcome: int = 0


@dataclass(frozen=True)
class State:
    saved: Config = Config()
    live: Config = Config()
    status: int = 1
    disabled: bool = False
    drained: bool = False
    path: str = ''
    flow: str = ''
    leases: tuple = ()
    prior: Config | None = None


def step(s, call):
    """Yield only transitions that explain this particular response."""
    op, arg, code = call.op, call.arg, call.code
    if code == 'UNKNOWN':
        # The client left. Its request might not have reached the owner.
        yield s
    if op == 'discard':
        if code == 'CANCELLED':  # no final upload frame, hence no handoff
            yield s
        return
    # This fixture has no restart-only edits. Only disabling a session or
    # deleting its neighbor changes the negotiated membership after planning.
    current = s.live == Config() and not s.disabled
    fenced = s.prior is not None or s.saved != s.live
    failure = None
    if op in ('apply', 'stream', 'gnmi', 'delete'):
        if fenced or (op in ('apply', 'stream') and not current):
            failure = 'FAILED_PRECONDITION'
        elif op == 'delete' and not s.live.present:
            failure = 'NOT_FOUND'
    elif op in ('confirm', 'abort', 'expire') and s.prior is None:
        failure = 'FAILED_PRECONDITION'
    elif op in ('path', 'flow') and getattr(s, op) not in ('', arg):
        failure = 'FAILED_PRECONDITION'
    elif op == 'renew' and dict(s.leases).get(arg) != call.value:
        failure = 'FAILED_PRECONDITION'
    if failure:
        if code == failure:
            yield s
        return
    if code not in ('OK', 'UNKNOWN'):
        return
    if op == 'token':
        if call.value == current:
            yield s
    elif op == 'edit':
        yield replace(s, saved=Config(deny=True) if arg == 'policy' else Config(desc='manual'))
    elif op == 'reload':
        yield replace(s, live=s.saved)
    elif op in ('apply', 'stream', 'gnmi', 'delete'):
        if op == 'delete':
            cfg = replace(s.live, present=False)
        elif op == 'gnmi':
            cfg = replace(s.live, desc=arg)
        else:
            cfg = Config(desc=arg)
        if arg == 'pending':
            yield replace(s, live=cfg, saved=cfg, prior=s.live, status=2)
        else:
            yield replace(s, live=cfg, saved=cfg)
    elif op == 'confirm':
        yield replace(s, prior=None, status=3)
    elif op in ('abort', 'expire'):
        yield replace(s, saved=s.prior, live=s.prior, prior=None, status=4 if op == 'abort' else 5)
    elif op == 'disable':
        yield replace(s, disabled=True)
    elif op == 'drain':
        yield replace(s, drained=arg != 'clear')
    elif op in ('path', 'flow'):
        if code == 'OK' and call.outcome != (3 if getattr(s, op) else 1):
            return
        # One opaque generation per owner across both families. A lost
        # reply can leave it unobserved until another add by the same owner.
        leases = dict(s.leases)
        generation = leases.get(arg)
        if code == 'OK':
            if generation and generation != call.value:
                return
            if arg not in leases and call.value in leases.values():
                return
            generation = call.value
        leases[arg] = generation
        yield replace(s, **{op: arg}, leases=tuple(sorted(leases.items())))
    elif op == 'renew':
        yield s
    elif op == 'lease_expiry':
        yield replace(s, leases=tuple(pair for pair in s.leases if pair[0] != arg),
                      flow='' if s.flow == arg else s.flow, path='' if s.path == arg else s.path)
    elif op == 'restart':
        cfg = s.prior or s.saved
        yield State(saved=cfg, live=cfg)
