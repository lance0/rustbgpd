#!/usr/bin/env python3
"""Reject proto field names that collide with functions generated for clients.

For `optional string password`, C++ generates `has_password()` and C#
generates `HasPassword`. A field `has_password` in the same message needs the
same name, so the client does not compile. Reads a `buf build` image as JSON
on standard input. The vendored packages are not checked.

A few reserved names, such as `set_password`, would compile as overloads. They
are refused as well: the generated code would be hard to read.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator

# Functions of every generated C++ or Java message.
MESSAGE_FUNCTIONS = {
    "default_instance",
    "descriptor",
    "internal_default_instance",
    "mutable_unknown_fields",
    "unknown_fields",
}


def generated_names(field: dict) -> set[str]:
    """Names that a field generates besides its own."""
    name, kind = field["name"], field["type"]
    names = {f"clear_{name}", f"set_{name}"}
    text = kind in ("TYPE_STRING", "TYPE_BYTES")
    if kind == "TYPE_STRING":
        names.add(f"{name}_bytes")  # Java: getNameBytes()
    if field["label"] == "LABEL_REPEATED":
        return names | {f"{name}_size", f"add_{name}", f"mutable_{name}"}
    if text or kind == "TYPE_MESSAGE":
        names |= {f"mutable_{name}", f"release_{name}", f"set_allocated_{name}"}
    if kind == "TYPE_MESSAGE" or "oneofIndex" in field:
        names.add(f"has_{name}")
    return names


def message_errors(path: str, message: dict) -> Iterator[str]:
    path = f"{path}.{message['name']}"
    fields = message.get("field", [])
    owners = {name: "every message" for name in MESSAGE_FUNCTIONS}
    for field in fields:
        for name in generated_names(field):
            owners[name] = f"field {field['name']}"
    # An `optional` field sits in a oneof of its own, which generates nothing.
    synthetic = {field["oneofIndex"] for field in fields if field.get("proto3Optional")}
    for index, oneof in enumerate(message.get("oneofDecl", [])):
        if index not in synthetic:
            name = oneof["name"]
            for generated in (f"{name}_case", f"clear_{name}", f"has_{name}"):
                owners[generated] = f"oneof {name}"
    for field in fields:
        if owner := owners.get(field["name"]):
            yield f"{path}.{field['name']}: the name is also generated for {owner}"
    for nested in message.get("nestedType", []):
        yield from message_errors(path, nested)


def errors(image: dict) -> list[str]:
    files = [file for file in image["file"] if file["package"].startswith("rustbgpd.")]
    if not files:
        raise ValueError("the image has no rustbgpd package")
    return [
        error
        for file in files
        for message in file.get("messageType", [])
        for error in message_errors(file["package"], message)
    ]


def main() -> int:
    found = errors(json.load(sys.stdin))
    for error in found:
        print(error, file=sys.stderr)
    if found:
        print("rename the field: generated clients may not compile", file=sys.stderr)
        return 1
    print("proto field names have no collisions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
