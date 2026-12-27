"""Search real-time orders, not just permutations of successful writes."""

from dataclasses import replace
from functools import cache

from oracle import State, step


def explain(calls, observed, transition=step, initial=None):
    # A disconnect ends the caller's wait, not necessarily the daemon's work.
    # Even these requests must settle (or be lost) before the next boot.
    before = [sum(1 << j for j, other in enumerate(calls) if j != i and
                  (c.op == 'restart' and j < i or other.code != 'UNKNOWN' and other.end < c.start))
              for i, c in enumerate(calls)]

    @cache
    def search(remaining, state):
        if not remaining:
            if all(getattr(state, k) == v for k, v in observed.items()):
                return state, ()
            return None
        for i, call in enumerate(calls):
            if remaining & (1 << i) and not remaining & before[i]:
                for after in transition(state, call):
                    result = search(remaining ^ (1 << i), after)
                    if result:
                        return result[0], (i, *result[1])
        return None

    return search((1 << len(calls)) - 1, initial if initial is not None else State())


def challenge(calls, observed):
    """Break one model rule per run, using the same real replies and observations."""
    for field in ('saved', 'live', 'status', 'disabled', 'drained', 'path', 'flow', 'leases'):
        def forget(state, call, field=field):
            for after in step(state, call):
                yield replace(after, **{field: getattr(state, field)})

        assert observed[field] != getattr(State(), field), field
        assert explain(calls, observed, forget) is None, ('missed mutation', field)
        print('rejected model ignoring changes to', field, flush=True)
