#!/usr/bin/env python3
"""Tests for the check of generated client names."""

import unittest

from scripts import check_proto_names as checker


def field(name: str, kind: str = "STRING", label: str = "OPTIONAL", **extra) -> dict:
    return {"name": name, "type": f"TYPE_{kind}", "label": f"LABEL_{label}", **extra}


def optional(name: str, index: int, kind: str = "STRING") -> dict:
    return field(name, kind, oneofIndex=index, proto3Optional=True)


def collisions(*fields: dict, oneofs: tuple[str, ...] = ()) -> list[str]:
    message = {"name": "M", "field": list(fields), "oneofDecl": [{"name": n} for n in oneofs]}
    # Nested, so that the walk into nested messages is covered too.
    outer = {"name": "Outer", "nestedType": [message]}
    image = {"file": [{"package": "rustbgpd.v1", "messageType": [outer]}]}
    prefix = "rustbgpd.v1.Outer.M."
    found = checker.errors(image)
    assert all(error.startswith(prefix) for error in found), found
    return [error.removeprefix(prefix).split(":")[0] for error in found]


class ProtoNamesTests(unittest.TestCase):
    def test_the_two_names_that_did_not_compile(self) -> None:
        password = optional("md5_password", 0)
        presence = optional("has_md5_password", 1, "BOOL")
        oneofs = ("_md5_password", "_has_md5_password")
        self.assertEqual(collisions(password, presence, oneofs=oneofs), ["has_md5_password"])
        presence["name"] = "md5_password_set"
        self.assertEqual(collisions(password, presence, oneofs=oneofs), [])

        self.assertEqual(collisions(field("descriptor", "BYTES")), ["descriptor"])
        self.assertEqual(collisions(field("raw_descriptor", "BYTES")), [])

    def test_each_generated_name(self) -> None:
        text, message = field("x"), field("x", "MESSAGE")
        number, many = field("x", "UINT32"), field("x", "UINT32", "REPEATED")
        texts = field("x", label="REPEATED")
        for owner, name in (
            (number, "set_x"),
            (number, "clear_x"),
            (text, "mutable_x"),
            (text, "release_x"),
            (text, "x_bytes"),
            (message, "has_x"),
            (message, "set_allocated_x"),
            (many, "x_size"),
            (many, "add_x"),
            (many, "mutable_x"),
            (texts, "x_bytes"),
        ):
            with self.subTest(name=name):
                self.assertEqual(collisions(owner, field(name, "BOOL")), [name])

    def test_names_that_are_not_generated(self) -> None:
        number = field("x", "UINT32")
        for name in ("has_x", "x_size", "mutable_x", "x_bytes", "add_x", "x_case"):
            with self.subTest(name=name):
                self.assertEqual(collisions(number, field(name, "BOOL")), [])

    def test_oneof(self) -> None:
        member = field("x", "UINT32", oneofIndex=0)
        for name in ("has_x", "choice_case", "has_choice", "clear_choice"):
            with self.subTest(name=name):
                found = collisions(member, field(name, "BOOL"), oneofs=("choice",))
                self.assertEqual(found, [name])

    def test_other_packages_are_skipped_but_not_ours(self) -> None:
        vendored = {
            "package": "gnmi",
            "messageType": [{"name": "M", "field": [field("descriptor")]}],
        }
        ours = {"package": "rustbgpd.gnmi_dialout.v1"}
        self.assertEqual(checker.errors({"file": [vendored, ours]}), [])
        with self.assertRaises(ValueError):
            checker.errors({"file": [vendored]})


if __name__ == "__main__":
    unittest.main()
