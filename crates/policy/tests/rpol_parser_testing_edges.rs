//! Parser and in-language test-runner diagnostics and diagnostic-message
//! edges exercised through the public `.rpol` frontend.

use rustbgpd_policy::datasets::DatasetKind;
use rustbgpd_policy::rpol::{check_rpol, parse_call_args, parse_dataset_text};

fn rendered(source: &str) -> String {
    let report = check_rpol(source);
    assert!(
        !report.diagnostics.is_empty(),
        "expected diagnostics for {source:?}"
    );
    report.diagnostics.render("test.rpol", source, false)
}

fn assert_error_contains(source: &str, needle: &str) {
    let output = rendered(source);
    assert!(output.contains(needle), "missing {needle:?} in:\n{output}");
    assert!(
        output.contains("test.rpol:"),
        "diagnostic does not name the file and line:\n{output}"
    );
}

#[test]
fn asn_member_u32_arg_and_prefix_text_diagnostics() {
    assert_error_contains("asn-set s {", "expected an ASN");
    assert_error_contains(
        "policy p { term t { prepend as \"x\" 1; accept } }",
        "expected an ASN, `self`, `peer`, `origin`, or `path-first`, found string",
    );

    for (prefix, message) in [
        (
            "10.0.0.0/256",
            "invalid prefix `10.0.0.0/256`: invalid prefix length",
        ),
        ("10.0.0.0/33", "IPv4 prefix length exceeds 32"),
        ("2001:db8::/129", "IPv6 prefix length exceeds 128"),
        ("2001:db8::1/64", "host bits set beyond /64"),
        ("999.0.0.0/8", "invalid address"),
    ] {
        assert_error_contains(&format!("prefix-set p {{ {prefix} }}"), message);
    }
}

#[test]
fn dataset_text_lex_error_and_record_cap() {
    let err = parse_dataset_text("10.0.0.0/8\n?\n", DatasetKind::Prefix)
        .expect_err("the second line does not lex");
    assert!(err.starts_with("line 2: "), "{err}");

    let text = "1\n".repeat(1_000_001);
    let err = parse_dataset_text(&text, DatasetKind::Asn).expect_err("over the record cap");
    assert_eq!(err, "line 1000001: more than 1000000 records");
}

#[test]
fn parser_refusals_render_file_and_line() {
    for (source, message) in [
        (
            "policy p { term t { if 1 { accept } } }",
            "expected a condition",
        ),
        (
            "policy p { term t { if route.med ==",
            "expected a comparison operand",
        ),
        (
            "policy p { term t { set med \"x\"; accept } }",
            "expected a u32 value",
        ),
        (
            "policy p { term t { if route.med == \"x\" + 1 { accept } } }",
            "arithmetic requires u32 operands",
        ),
        (
            "policy p { term t { if route.med { accept } } }",
            "expected an operator",
        ),
        (
            "policy p { term t { if route.med + 1 { accept } } }",
            "expected a comparison operator",
        ),
        (
            "policy p { term t { if route { accept } } }",
            "expected `.` and a field name",
        ),
        (
            "test t { route { next-hop \"x\" } expect p == accept }",
            "expected an IP address",
        ),
        (
            "test t { route { next-hop 999.0.0.1 } expect p == accept }",
            "invalid IP address `999.0.0.1`",
        ),
        (
            "test t { route { communities [",
            "expected a community literal",
        ),
        (
            "community-set c {",
            "expected a community literal or pattern",
        ),
        (
            "policy p { term t { add ext-community RT:70000:70000; accept } }",
            "local administrator exceeds 65535",
        ),
        ("dataset foo", "expected a dataset kind"),
        ("test t { dataset d { ", "expected a dataset member"),
        (
            "test t { dataset d { \"x\" } route { } expect p == accept }",
            "expected a dataset member (a prefix entry",
        ),
        (
            "prefix-set p { 10.0.0.0/8 ge 33 }",
            "prefix length bound 33 exceeds 32",
        ),
        ("policy p(x:", "expected a parameter type"),
        (
            "policy p(x: bogus) { term t { accept } }",
            "expected a parameter type",
        ),
        (
            "policy p { term t { for x in 1 { accept } } }",
            "expected an iteration source",
        ),
        (
            "policy p { term t { set bogus 1; accept } }",
            "unknown `set` target `bogus`",
        ),
        (
            "policy p { term t { remove bogus 65000:1; accept } }",
            "unknown community kind `bogus`",
        ),
        ("test t { route { } }", "test has no `expect`"),
        (
            "test t { route { } peer { bogus 1 } expect p == accept }",
            "unknown peer fixture field `bogus`",
        ),
        (
            "test t { route { } expect p == maybe }",
            "expected `accept`, `reject`, or `error`",
        ),
        (
            "test t { route { } expect p == accept with bogus 1 }",
            "unknown `with` assertion `bogus`",
        ),
    ] {
        assert_error_contains(source, message);
    }
}

#[test]
fn typeck_refusals_render_file_and_line() {
    for (source, message) in [
        (
            "policy p { term t { if route.as-path.bogus == 1 { accept } } }",
            "field `as-path` has no sub-field `bogus`",
        ),
        (
            "policy p { term t { for x in route.bogus { accept } } }",
            "unknown field `route.bogus`",
        ),
        (
            "policy p(c: community) { term t { if route.bogus has c { accept } } }",
            "unknown field `route.bogus`",
        ),
        (
            "policy p { term t { if exists route.bogus { accept } } }",
            "unknown field `route.bogus`",
        ),
        (
            "policy p { term t { if route.bogus has 65000:1 { accept } } }",
            "unknown field `route.bogus`",
        ),
        (
            "policy p { term t { if route.bogus contains 65000 { accept } } }",
            "unknown field `route.bogus`",
        ),
        (
            "policy p { term t { if route.next-hop == route.bogus { accept } } }",
            "unknown field `route.bogus`",
        ),
        (
            "community-set empty {}
             policy target(s: community-set) { term t { remove community in s; accept } }
             policy p { term t { apply target(empty); accept } }",
            "community-set `empty` has no standard-community members",
        ),
    ] {
        assert_error_contains(source, message);
    }
}

#[test]
fn call_reference_refusals_name_the_problem() {
    let missing = parse_call_args("(x)").expect_err("missing policy name");
    assert!(
        missing.contains("missing policy name before `(`"),
        "{missing}"
    );
    let empty = parse_call_args("p()").expect_err("empty argument list");
    assert!(
        empty.contains("empty argument list") && empty.contains("write the bare name instead"),
        "{empty}"
    );
}
