"""One generated configuration and the matching lab peers."""

from dataclasses import dataclass


def transport6(ip):
    """Give each private IPv4 subnet its own ULA /64."""
    a, b, c, host = ip.split(".")
    return f"fd42:{a}:{b}:{c}::42:{host}"


@dataclass(frozen=True)
class Case:
    label: str
    text: str
    asns: tuple[int, int] = (65000, 65000)
    password: str | None = None
    include: str | None = None
