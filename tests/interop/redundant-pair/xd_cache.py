"""One independent exchange-filters RTR cache per server, controlled over stdin."""

import json
import sys

from events2 import offline
from lab import Cache


def main():
    cache = Cache([])
    cache.retry = 1
    for line in sys.stdin:
        change = json.loads(line)
        if change is True:
            offline(cache)  # drop every stream and refuse RTR until restored
        elif change is False:
            cache.offline = False
        else:
            cache.publish(set(map(tuple, change)))
        print(json.dumps([cache.port, len(cache.tables) - 1]), flush=True)


if __name__ == '__main__':
    main()
