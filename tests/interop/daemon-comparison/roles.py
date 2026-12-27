"""Histories with an input-derived oracle in both modes."""

from importlib import import_module
import sys

MODULES = {
    "rpki-rs": "validation",
    "rpki-rr": "validation",
    "pcb": "pcb",
    "orr": "orr",
    "mp": "mp",
    "evpn": "evpn",
}


def lab(role):
    return import_module(MODULES[role]) if role in MODULES else None


if __name__ == "__main__":
    from speaker import main

    main(import_module(MODULES[sys.argv[1]]).Lab)
