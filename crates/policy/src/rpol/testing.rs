//! The in-language `test` block runner: fixtures become
//! [`RouteContext`]s, expectations run through the real IR evaluator.
//!
//! `with` assertions check the evaluation result's **modifications**
//! (`set local-pref` produced `Some(200)`, an added community is in
//! the add list, …), not a post-application attribute image — the
//! frontend has no route to apply them to. Fixture defaults mirror
//! evaluation semantics: omitted `local-pref`/`med` are absent
//! attributes (so comparisons see the RFC 4271 implicit 100/0),
//! omitted `rpki` is `not-found`, omitted `aspa` is `unknown`.

use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_wire::{
    AsPath, AsPathSegment, AspaValidation, ExtendedCommunity, LargeCommunity, Prefix,
    RpkiValidation,
};

use crate::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use crate::engine::{
    NamedPolicy, NextHopAction, PolicyAction, PolicyChain, RouteContext, RouteFamily,
    RouteModifications, RouteType, ext_community_identity,
};
use crate::ir::{CompiledChain, is_well_known_community};
use crate::sets::{AsnSet, CommunitySet, PrefixSet, PrefixSetEntry, SetStore};

use super::ast::{
    CallArg, CommunityKind, CommunityLit, DatasetEntryAst, ExpectDef, ExpectVerdict, NextHopArg,
    PeerField, RouteField, ScalarAttr, TestDef, WithAssertion,
};
use super::lower::{LoweredBranch, Lowerer, PolicyArg, ext_community_value};

/// The outcome of running a source file's `test` blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestReport {
    /// Number of `test` blocks executed.
    pub total: usize,
    /// Failed tests with human-readable reasons.
    pub failures: Vec<TestFailure>,
}

impl TestReport {
    /// Number of passing tests.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.total - self.failures.len()
    }

    /// True when every test passed.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// One failed in-language test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFailure {
    /// The `test` block's name.
    pub name: String,
    /// What went wrong (one line per failed expectation).
    pub message: String,
}

/// An owned route/peer fixture backing a borrowed [`RouteContext`].
#[derive(Debug, Default)]
pub(super) struct Fixture {
    prefix: Option<Prefix>,
    next_hop: Option<IpAddr>,
    communities: Vec<u32>,
    large_communities: Vec<LargeCommunity>,
    extended_communities: Vec<ExtendedCommunity>,
    as_path_str: String,
    /// Typed form of the fixture path, backing `for asn in
    /// route.as-path` (LAN-303).
    as_path: Option<AsPath>,
    as_path_len: usize,
    origin_asn: Option<u32>,
    local_pref: Option<u32>,
    med: Option<u32>,
    rpki: RpkiValidation,
    aspa: AspaValidation,
    route_type: Option<RouteType>,
    family: Option<RouteFamily>,
    evpn_route_type: Option<u8>,
    peer_address: Option<IpAddr>,
    peer_asn: Option<u32>,
    /// Backs `prepend as self` (LAN-296); stamped onto the chain under
    /// test, mirroring how the config resolver stamps `[global] asn`.
    pub(super) local_asn: Option<u32>,
    peer_group: Option<String>,
}

impl Fixture {
    pub(super) fn build(test: &TestDef) -> Self {
        let mut fixture = Fixture::default();
        for field in &test.route {
            match field {
                RouteField::Prefix(prefix, _) => fixture.prefix = Some(*prefix),
                RouteField::NextHop(addr, _) => fixture.next_hop = Some(*addr),
                RouteField::LocalPref(value, _) => fixture.local_pref = Some(*value),
                RouteField::Med(value, _) => fixture.med = Some(*value),
                RouteField::Communities(lits, _) => {
                    for lit in lits {
                        if let CommunityLit::Standard(value) = lit.node {
                            fixture.communities.push(value);
                        }
                    }
                }
                RouteField::LargeCommunities(lits, _) => {
                    for lit in lits {
                        if let CommunityLit::Large(lc) = lit.node {
                            fixture.large_communities.push(lc);
                        }
                    }
                }
                RouteField::ExtCommunities(lits, _) => {
                    for lit in lits {
                        match lit.node {
                            CommunityLit::Ext {
                                route_target,
                                global,
                                local,
                                ipv4_admin,
                            } => fixture.extended_communities.push(ext_community_value(
                                route_target,
                                global,
                                local,
                                ipv4_admin,
                            )),
                            CommunityLit::ExtRaw(raw) => fixture
                                .extended_communities
                                .push(ExtendedCommunity::new(raw)),
                            CommunityLit::Standard(_) | CommunityLit::Large(_) => {}
                        }
                    }
                }
                RouteField::AsPath(path) => {
                    // The string, length, and origin derive from the
                    // typed path exactly as live evaluation derives them
                    // from a received AS_PATH: canonical rendering,
                    // RFC 4271 length (an AS_SET counts 1), and the last
                    // ASN of the rightmost AS_SEQUENCE.
                    let typed = parse_fixture_as_path(&path.node)
                        .expect("typechecked: fixture as-path parses");
                    if let Some(typed) = &typed {
                        fixture.as_path_str = typed.to_aspath_string();
                        fixture.as_path_len = typed.len();
                        fixture.origin_asn = typed.origin_asn();
                    }
                    fixture.as_path = typed;
                }
                RouteField::Rpki(state) => {
                    fixture.rpki = match state.node.as_str() {
                        "valid" => RpkiValidation::Valid,
                        "invalid" => RpkiValidation::Invalid,
                        _ => RpkiValidation::NotFound,
                    };
                }
                RouteField::Aspa(state) => {
                    fixture.aspa = match state.node.as_str() {
                        "valid" => AspaValidation::Valid,
                        "invalid" => AspaValidation::Invalid,
                        _ => AspaValidation::Unknown,
                    };
                }
                RouteField::RouteType(kind) => {
                    fixture.route_type = Some(match kind.node.as_str() {
                        "local" => RouteType::Local,
                        "internal" => RouteType::Internal,
                        _ => RouteType::External,
                    });
                }
                RouteField::EvpnRouteType(value, _) => {
                    fixture.evpn_route_type =
                        Some(u8::try_from(*value).expect("typechecked range"));
                }
                // Typed family knowledge comes only from an explicit
                // fixture statement — never inferred from the fixture
                // prefix's shape (the ADR-0077 honest-context rule).
                RouteField::Family(name) => {
                    fixture.family = Some(super::lower::family_value(&name.node));
                }
            }
        }
        for field in &test.peer {
            match field {
                PeerField::Address(addr) => fixture.peer_address = Some(*addr),
                PeerField::Asn(asn) => fixture.peer_asn = Some(*asn),
                PeerField::LocalAs(asn) => fixture.local_asn = Some(*asn),
                PeerField::Group(group) => fixture.peer_group = Some(group.node.clone()),
            }
        }
        fixture
    }

    pub(super) fn context(&self) -> RouteContext<'_> {
        RouteContext {
            prefix: self.prefix,
            next_hop: self.next_hop,
            extended_communities: &self.extended_communities,
            communities: &self.communities,
            large_communities: &self.large_communities,
            as_path_str: &self.as_path_str,
            as_path: self.as_path.as_ref(),
            as_path_len: self.as_path_len,
            origin_asn: self.origin_asn,
            validation_state: self.rpki,
            aspa_state: self.aspa,
            peer_address: self.peer_address,
            peer_asn: self.peer_asn,
            peer_group: self.peer_group.as_deref(),
            route_type: self.route_type,
            family: self.family,
            evpn_route_type: self.evpn_route_type,
            local_pref: self.local_pref,
            med: self.med,
        }
    }
}

/// Why a fixture `as-path` string is not an AS path: the byte range
/// within the string, and what is wrong there.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct AsPathFixtureError {
    pub(super) offset: usize,
    pub(super) len: usize,
    pub(super) message: String,
}

/// Parse a fixture `as-path` string strictly: decimal ASNs separated by
/// whitespace, with `{...}` grouping an `AS_SET` (the form
/// `AsPath::to_aspath_string` renders). Plain ASNs accumulate into
/// `AS_SEQUENCE` segments in written order. Anything else — a comma, a
/// word, a nested, empty or unbalanced brace — is an error, so a typo
/// cannot silently become an absent or shorter path. A blank string is
/// a route without an `AS_PATH` (`Ok(None)`).
pub(super) fn parse_fixture_as_path(text: &str) -> Result<Option<AsPath>, AsPathFixtureError> {
    let error = |offset: usize, len: usize, message: String| AsPathFixtureError {
        offset,
        len,
        message,
    };
    let mut segments: Vec<AsPathSegment> = Vec::new();
    // Byte offset of the open `{`, while inside an AS_SET.
    let mut open_set: Option<usize> = None;
    let mut chars = text.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            c if c.is_whitespace() => {}
            '{' => {
                if open_set.is_some() {
                    return Err(error(offset, 1, "AS_SETs do not nest".into()));
                }
                open_set = Some(offset);
                segments.push(AsPathSegment::AsSet(Vec::new()));
            }
            '}' => {
                let Some(open) = open_set.take() else {
                    return Err(error(offset, 1, "`}` without a matching `{`".into()));
                };
                if matches!(segments.last(), Some(AsPathSegment::AsSet(asns)) if asns.is_empty()) {
                    return Err(error(open, offset + 1 - open, "empty AS_SET".into()));
                }
                if let Some(&(next, ch)) = chars.peek()
                    && !ch.is_whitespace()
                {
                    return Err(error(
                        next,
                        ch.len_utf8(),
                        format!("unexpected `{ch}` after `}}`; separate segments with spaces"),
                    ));
                }
            }
            '0'..='9' => {
                let mut end = offset + 1;
                while let Some(&(next, digit)) = chars.peek() {
                    if !digit.is_ascii_digit() {
                        break;
                    }
                    end = next + 1;
                    chars.next();
                }
                let word = &text[offset..end];
                let asn = word.parse::<u32>().map_err(|_| {
                    error(
                        offset,
                        end - offset,
                        format!("ASN `{word}` exceeds 4294967295"),
                    )
                })?;
                if let Some(&(next, ch)) = chars.peek()
                    && !ch.is_whitespace()
                    && ch != '}'
                {
                    return Err(error(
                        next,
                        ch.len_utf8(),
                        format!("unexpected `{ch}` after ASN `{word}`; separate ASNs with spaces"),
                    ));
                }
                match (open_set.is_some(), segments.last_mut()) {
                    (true, Some(AsPathSegment::AsSet(asns)))
                    | (false, Some(AsPathSegment::AsSequence(asns))) => asns.push(asn),
                    _ => segments.push(AsPathSegment::AsSequence(vec![asn])),
                }
            }
            other => {
                return Err(error(
                    offset,
                    other.len_utf8(),
                    format!("unexpected `{other}`; expected an ASN, `{{`, or `}}`"),
                ));
            }
        }
    }
    if let Some(open) = open_set {
        return Err(error(open, 1, "unclosed `{`".into()));
    }
    Ok((!segments.is_empty()).then_some(AsPath { segments }))
}

/// Execute every `test` block against the lowered policies.
pub(super) fn run_tests(
    tests: &[TestDef],
    lowerer: &mut Lowerer<'_>,
    store: &mut SetStore,
) -> TestReport {
    run_tests_recording(tests, lowerer, store, None)
}

fn record_chain_coverage(
    accum: &mut super::coverage::CoverageAccum,
    chain: &CompiledChain,
    members: &[(Arc<CompiledChain>, Vec<Option<LoweredBranch>>)],
    ctx: &RouteContext<'_>,
) {
    let mut evaluated = chain.zero_term_hits();
    let mut matched = chain.zero_term_hits();
    let _ = chain.evaluate_recording_coverage(ctx, &mut evaluated, &mut matched);
    for (index, (member, row_branches)) in members.iter().enumerate() {
        accum.record_walk(
            &member.policies[0],
            &evaluated[index],
            &matched[index],
            row_branches,
        );
    }
}

/// [`run_tests`] optionally feeding a coverage accumulator (LAN-323):
/// with `Some`, every `expect` walk is re-run through the
/// coverage-recording evaluator (identical decision semantics) and its
/// evaluated/matched grids folded per source term. Test outcomes are
/// unaffected.
pub(super) fn run_tests_recording(
    tests: &[TestDef],
    lowerer: &mut Lowerer<'_>,
    store: &mut SetStore,
    mut coverage: Option<&mut super::coverage::CoverageAccum>,
) -> TestReport {
    let mut report = TestReport {
        total: tests.len(),
        failures: Vec::new(),
    };
    for test in tests {
        let fixture = Fixture::build(test);
        let ctx = fixture.context();
        let mut problems: Vec<String> = Vec::new();
        // LAN-305: the test's `dataset NAME { ... }` overrides are its
        // dataset content — fresh generation-1 handles per test, never
        // operator files. Kind agreement was typechecked.
        let mut bindings = DatasetBindings::new();
        for def in &test.datasets {
            let kind = lowerer
                .dataset_kind(&def.name.node)
                .expect("typechecked: override names a declared dataset");
            bindings.insert(Arc::new(DatasetHandle::new(
                &def.name.node,
                kind,
                override_data(kind, &def.entries),
            )));
        }
        for expect in &test.expects {
            let call = render_expect(expect);
            let (mut chain, members) =
                match assemble_chain_with_branches(expect, lowerer, store, &bindings) {
                    Ok(assembled) => assembled,
                    Err(problem) => {
                        problems.push(problem);
                        continue;
                    }
                };
            // The fixture's `peer { local-as N }` plays the config
            // resolver's role for `prepend as self` (LAN-296).
            chain.local_asn = fixture.local_asn;
            // LAN-323: attribute this walk's term coverage — a second,
            // decision-identical evaluation, so the assertion path
            // below stays exactly the shipped runner. Each chain member
            // contributes one policy, in order; its rows attribute to
            // the member's own source policy (the spliced copy carries
            // the call name instead).
            if let Some(accum) = coverage.as_deref_mut() {
                record_chain_coverage(accum, &chain, &members, &ctx);
            }
            let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
            // ADR-0103 Decision 4: an erroring evaluation is not a
            // clean verdict. `accept`/`reject` expectations FAIL on an
            // error with the error rendered; `error [KIND]` pins the
            // fail-closed rail itself.
            match (&expect.verdict, &evaluation.eval_error) {
                (ExpectVerdict::Error(expected_kind), Some(error)) => {
                    if let Some(expected) = expected_kind
                        && error.kind.label() != expected.node
                    {
                        problems.push(format!(
                            "{call}: expected error {}, got error {} ({})",
                            expected.node,
                            error.kind.label(),
                            error,
                        ));
                    }
                    continue;
                }
                (ExpectVerdict::Error(_), None) => {
                    problems.push(format!(
                        "{call}: expected an evaluation error, got {}",
                        verdict(result.action == PolicyAction::Permit),
                    ));
                    continue;
                }
                (ExpectVerdict::Accept | ExpectVerdict::Reject, Some(error)) => {
                    let hint = fixture_hint(error.kind);
                    problems.push(format!(
                        "{call}: expected {}, got evaluation error: {error} \
                         ({hint}use `== error {}` to test the error)",
                        verdict(matches!(expect.verdict, ExpectVerdict::Accept)),
                        error.kind.label(),
                    ));
                    continue;
                }
                (ExpectVerdict::Accept | ExpectVerdict::Reject, None) => {}
            }
            let accepted = result.action == PolicyAction::Permit;
            let expect_accept = matches!(expect.verdict, ExpectVerdict::Accept);
            if accepted != expect_accept {
                problems.push(format!(
                    "{call}: expected {}, got {}",
                    verdict(expect_accept),
                    verdict(accepted),
                ));
                continue;
            }
            for assertion in &expect.with {
                if let Some(problem) = check_assertion(assertion, &result.modifications, &fixture) {
                    problems.push(format!("{call}: {problem}"));
                }
            }
            if expect.with_only
                && let Some(problem) = check_only(expect, &fixture, &result.modifications)
            {
                problems.push(format!("{call}: {problem}"));
            }
        }
        if !problems.is_empty() {
            report.failures.push(TestFailure {
                name: test.name.node.clone(),
                message: problems.join("; "),
            });
        }
    }
    report
}

/// Assemble an expectation's policies into one chain. Every expectation
/// is a chain — `expect p` has one member — built by the daemon's own
/// chain compiler, so tests run the same splice and cross-policy merge
/// the daemon runs. Also returns each member's own compiled policy, for
/// coverage attribution (the spliced copy carries the call name).
#[cfg(test)]
pub(super) fn assemble_chain(
    expect: &ExpectDef,
    lowerer: &mut Lowerer<'_>,
    store: &mut SetStore,
    bindings: &DatasetBindings,
) -> Result<(CompiledChain, Vec<Arc<CompiledChain>>), String> {
    let (chain, members) = assemble_chain_with_branches(expect, lowerer, store, bindings)?;
    Ok((chain, members.into_iter().map(|(m, _)| m).collect()))
}

#[allow(
    clippy::type_complexity,
    reason = "internal tuple pairing the assembled chain with per-member branch spans"
)]
fn assemble_chain_with_branches(
    expect: &ExpectDef,
    lowerer: &mut Lowerer<'_>,
    store: &mut SetStore,
    bindings: &DatasetBindings,
) -> Result<
    (
        CompiledChain,
        Vec<(Arc<CompiledChain>, Vec<Option<LoweredBranch>>)>,
    ),
    String,
> {
    let mut named = Vec::with_capacity(expect.calls.len());
    let mut members = Vec::with_capacity(expect.calls.len());
    // The daemon's chain-size cap (ADR-0103 Decision 3), charged per member
    // before it is retained, so repeating members cannot grow a test chain
    // past what a configured chain may hold.
    let mut budget = crate::compile::ChainNodeBudget::default();
    for member in &expect.calls {
        let args: Vec<CallArg> = member.args.iter().map(|arg| arg.node.clone()).collect();
        let (compiled, row_branches) = lowerer.instantiate_member_with_branches(
            &member.policy.node,
            &policy_args(&args),
            store,
            bindings,
        );
        let compiled = Arc::new(compiled);
        let missing = lowerer.take_missing_datasets();
        if !missing.is_empty() {
            return Err(format!(
                "{}: probes dataset{} {} with no `dataset {{ ... }}` override in this test",
                render_call(&member.policy.node, &args),
                if missing.len() == 1 { "" } else { "s" },
                missing.join(", "),
            ));
        }
        let call = render_call(&member.policy.node, &args);
        let member = NamedPolicy::from_rpol(call.clone(), Arc::clone(&compiled));
        budget
            .add_named(&member, store)
            .map_err(|reason| format!("chain member {call}: {reason}"))?;
        named.push(member);
        members.push((compiled, row_branches));
    }
    let chain = crate::compile::compile_chain(&PolicyChain::from_named(named), store);
    Ok((chain, members))
}

/// Build a test override's [`DatasetData`] from its parsed members.
/// Kind agreement between members and the declared kind is a
/// typecheck guarantee; mismatched members are unreachable here and
/// are skipped defensively.
pub(super) fn override_data(
    kind: DatasetKind,
    entries: &[super::diag::Spanned<DatasetEntryAst>],
) -> DatasetData {
    match kind {
        DatasetKind::Prefix => DatasetData::Prefix(PrefixSet::new(entries.iter().filter_map(
            |entry| match &entry.node {
                DatasetEntryAst::Prefix(p) => Some(PrefixSetEntry {
                    prefix: p.prefix,
                    ge: p.ge,
                    le: p.le,
                }),
                _ => None,
            },
        ))),
        DatasetKind::Asn => {
            DatasetData::Asn(AsnSet::with_members(entries.iter().filter_map(|entry| {
                match &entry.node {
                    DatasetEntryAst::Asn(asn) => Some(*asn),
                    _ => None,
                }
            })))
        }
        DatasetKind::Community => {
            let (criteria, patterns) =
                crate::sets::split_community_members(entries.iter().filter_map(|entry| {
                    match &entry.node {
                        DatasetEntryAst::Community(member) => Some(member),
                        _ => None,
                    }
                }));
            DatasetData::Community(CommunitySet::with_patterns(criteria, patterns))
        }
    }
}

fn fixture_hint(kind: crate::eval::EvalErrorKind) -> &'static str {
    use crate::engine::PrependAs;
    use crate::eval::EvalErrorKind::AbsentPrependOperand;
    match kind {
        AbsentPrependOperand(PrependAs::LocalAs) => {
            "supply `peer { local-as 64496 }` for `prepend as self`; "
        }
        AbsentPrependOperand(PrependAs::PeerAs) => {
            "supply `peer { asn 64497 }` for `prepend as peer`; "
        }
        AbsentPrependOperand(_) => "supply a nonempty `as-path` sequence in the route fixture; ",
        _ => "",
    }
}

fn verdict(accept: bool) -> &'static str {
    if accept { "accept" } else { "reject" }
}

pub(super) fn render_expect(expect: &ExpectDef) -> String {
    let calls = expect
        .calls
        .iter()
        .map(|call| {
            let args: Vec<CallArg> = call.args.iter().map(|arg| arg.node.clone()).collect();
            render_call(&call.policy.node, &args)
        })
        .collect::<Vec<_>>();
    if expect.chain {
        format!("chain [{}]", calls.join(", "))
    } else {
        calls.concat()
    }
}

/// Typechecked `expect` arguments for instantiation: literals become
/// constants and a name is a set (tests have no parameters of their own).
pub(super) fn policy_args(args: &[CallArg]) -> Vec<PolicyArg> {
    args.iter().map(PolicyArg::from_literal).collect()
}

pub(super) fn render_call(name: &str, args: &[CallArg]) -> String {
    if args.is_empty() {
        name.to_string()
    } else {
        format!(
            "{name}({})",
            args.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

fn check_assertion(
    assertion: &WithAssertion,
    mods: &RouteModifications,
    fixture: &Fixture,
) -> Option<String> {
    match assertion {
        WithAssertion::LocalPref(expected) => (mods.set_local_pref != Some(*expected)).then(|| {
            format!(
                "expected local-pref {expected}, got {}",
                render_opt(mods.set_local_pref)
            )
        }),
        WithAssertion::Med(expected) => (mods.set_med != Some(*expected))
            .then(|| format!("expected med {expected}, got {}", render_opt(mods.set_med))),
        WithAssertion::NextHop(arg) => {
            let expected = match arg {
                NextHopArg::Self_(_) => NextHopAction::Self_,
                NextHopArg::Addr(addr, _) => NextHopAction::Specific(*addr),
                NextHopArg::Param(_) => unreachable!("a test assertion names no parameter"),
            };
            (mods.set_next_hop.as_ref() != Some(&expected)).then(|| {
                format!(
                    "expected next-hop {}, got {}",
                    render_next_hop(Some(&expected)),
                    render_next_hop(mods.set_next_hop.as_ref()),
                )
            })
        }
        WithAssertion::Community(lit) => (!community_listed(&lit.node, mods, true))
            .then(|| format!("expected community {} to be added", lit_text(&lit.node))),
        WithAssertion::Removes(lit) => (!community_listed(&lit.node, mods, false)).then(|| {
            let mut message = format!("expected community {} to be removed", lit_text(&lit.node));
            if let CommunityLit::Standard(value) = lit.node
                && is_well_known_community(value)
            {
                message.push_str(
                    "; `remove community *` keeps well-known values; name this one explicitly",
                );
            }
            message
        }),
        WithAssertion::RemovesLargeAdmin(global) => {
            let matching = fixture
                .large_communities
                .iter()
                .filter(|lc| lc.global_admin == *global)
                .collect::<Vec<_>>();
            if matching.is_empty() {
                Some(format!("no fixture communities match {global}:*:*"))
            } else {
                matching
                    .into_iter()
                    .find(|lc| !mods.large_communities_remove.contains(lc))
                    .map(|lc| {
                        format!("expected community {lc} to be removed (matching {global}:*:*)")
                    })
            }
        }
        WithAssertion::RemovesAll(kind) => check_removes_all(*kind, mods, fixture),
        WithAssertion::NotRemoved(lit) => {
            let present = match lit.node {
                CommunityLit::Standard(value) => fixture.communities.contains(&value),
                CommunityLit::Large(value) => fixture.large_communities.contains(&value),
                CommunityLit::Ext { .. } | CommunityLit::ExtRaw(_) => {
                    let key = ext_community_identity(ext_value(&lit.node));
                    fixture
                        .extended_communities
                        .iter()
                        .any(|ec| ext_community_identity(*ec) == key)
                }
            };
            if present {
                community_listed(&lit.node, mods, false).then(|| {
                    format!(
                        "expected community {} not to be removed",
                        lit_text(&lit.node)
                    )
                })
            } else {
                Some(format!(
                    "community {} is absent from the fixture",
                    lit_text(&lit.node)
                ))
            }
        }
        WithAssertion::WithoutCommunity(lit) => community_listed(&lit.node, mods, true)
            .then(|| format!("expected community {} not to be added", lit_text(&lit.node))),
        WithAssertion::Without(attr) => {
            let set = match attr {
                ScalarAttr::LocalPref => mods.set_local_pref.map(|v| v.to_string()),
                ScalarAttr::Med => mods.set_med.map(|v| v.to_string()),
                ScalarAttr::NextHop => mods
                    .set_next_hop
                    .as_ref()
                    .map(|action| render_next_hop(Some(action))),
                ScalarAttr::Prepend => {
                    (!mods.as_path_prepend.is_empty()).then(|| render_prepend(mods))
                }
            };
            set.map(|value| format!("expected no {} change, got {value}", attr.keyword()))
        }
        WithAssertion::Prepend(..) | WithAssertion::PrependPath(_) => {
            check_prepend(assertion, mods)
        }
    }
}

/// Both prepend forms pin the whole sequence placed in front of the path.
fn check_prepend(assertion: &WithAssertion, mods: &RouteModifications) -> Option<String> {
    let actual = mods.prepended_asns();
    let (matches, written) = match assertion {
        // Compared without expanding the count.
        WithAssertion::Prepend(asn, count) => (
            u32::try_from(actual.len()) == Ok(*count) && actual.iter().all(|value| value == asn),
            format!("as {asn} {count}"),
        ),
        WithAssertion::PrependPath(asns) => (actual == *asns, format!("\"{}\"", join_asns(asns))),
        _ => return None,
    };
    (!matches).then(|| format!("expected prepend {written}, got {}", render_prepend(mods)))
}

/// The prepended ASNs as a quoted sequence, or `none`.
fn render_prepend(mods: &RouteModifications) -> String {
    let asns = mods.prepended_asns();
    if asns.is_empty() {
        "none".to_string()
    } else {
        format!("\"{}\"", join_asns(&asns))
    }
}

fn join_asns(asns: &[u32]) -> String {
    asns.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn check_only(expect: &ExpectDef, fixture: &Fixture, mods: &RouteModifications) -> Option<String> {
    let mut unlisted = mods.clone();
    for assertion in &expect.with {
        discard_asserted(assertion, fixture, &mut unlisted);
    }
    (unlisted != RouteModifications::default())
        .then(|| format!("unexpected modifications: {unlisted:?}"))
}

/// Remove the asserted changes; any remainder violates `with only`.
fn discard_asserted(assertion: &WithAssertion, fixture: &Fixture, mods: &mut RouteModifications) {
    match assertion {
        WithAssertion::LocalPref(_) => mods.set_local_pref = None,
        WithAssertion::Med(_) => mods.set_med = None,
        WithAssertion::NextHop(_) => mods.set_next_hop = None,
        WithAssertion::Prepend(_, _) | WithAssertion::PrependPath(_) => {
            mods.as_path_prepend.clear();
        }
        WithAssertion::RemovesLargeAdmin(global) => mods
            .large_communities_remove
            .retain(|lc| lc.global_admin != *global || !fixture.large_communities.contains(lc)),
        WithAssertion::RemovesAll(kind) => match kind {
            CommunityKind::Standard => mods.communities_remove.retain(|value| {
                is_well_known_community(*value) || !fixture.communities.contains(value)
            }),
            CommunityKind::Ext => {
                let fixture: std::collections::HashSet<_> = fixture
                    .extended_communities
                    .iter()
                    .copied()
                    .map(ext_community_identity)
                    .collect();
                mods.extended_communities_remove
                    .retain(|value| !fixture.contains(&ext_community_identity(*value)));
            }
            CommunityKind::Large => mods
                .large_communities_remove
                .retain(|value| !fixture.large_communities.contains(value)),
            // The parser gives `removes` assertions a single kind.
            CommunityKind::Any => {}
        },
        WithAssertion::Community(lit) | WithAssertion::Removes(lit) => {
            let add = matches!(assertion, WithAssertion::Community(_));
            match lit.node {
                CommunityLit::Standard(value) => if add {
                    &mut mods.communities_add
                } else {
                    &mut mods.communities_remove
                }
                .retain(|v| *v != value),
                CommunityLit::Large(value) => if add {
                    &mut mods.large_communities_add
                } else {
                    &mut mods.large_communities_remove
                }
                .retain(|v| *v != value),
                CommunityLit::Ext { .. } | CommunityLit::ExtRaw(_) => {
                    let expected = ext_value(&lit.node);
                    if add {
                        mods.extended_communities_add.retain(|v| *v != expected);
                    } else {
                        let key = ext_community_identity(expected);
                        mods.extended_communities_remove
                            .retain(|v| ext_community_identity(*v) != key);
                    }
                }
            }
        }
        WithAssertion::NotRemoved(_)
        | WithAssertion::WithoutCommunity(_)
        | WithAssertion::Without(_) => {}
    }
}

fn ext_value(lit: &CommunityLit) -> ExtendedCommunity {
    match *lit {
        CommunityLit::Ext {
            route_target,
            global,
            local,
            ipv4_admin,
        } => ext_community_value(route_target, global, local, ipv4_admin),
        CommunityLit::ExtRaw(raw) => ExtendedCommunity::new(raw),
        _ => unreachable!("extended community literal"),
    }
}

/// Whether `lit` is in the modification add list (`added`) or remove
/// list (`!added`) of its kind.
fn community_listed(
    lit: &CommunityLit,
    mods: &crate::engine::RouteModifications,
    added: bool,
) -> bool {
    match *lit {
        CommunityLit::Standard(value) => if added {
            &mods.communities_add
        } else {
            &mods.communities_remove
        }
        .contains(&value),
        CommunityLit::Large(lc) => if added {
            &mods.large_communities_add
        } else {
            &mods.large_communities_remove
        }
        .contains(&lc),
        CommunityLit::Ext { .. } | CommunityLit::ExtRaw(_) => {
            if added {
                mods.extended_communities_add.contains(&ext_value(lit))
            } else {
                let key = ext_community_identity(ext_value(lit));
                mods.extended_communities_remove
                    .iter()
                    .any(|ec| ext_community_identity(*ec) == key)
            }
        }
    }
}

/// `removes <kind> *`: every fixture value the scrub targets is removed —
/// every value of the kind, except well-known standard communities, which
/// `remove community *` keeps.
fn check_removes_all(
    kind: CommunityKind,
    mods: &RouteModifications,
    fixture: &Fixture,
) -> Option<String> {
    // Each kind compares under the identity the runtime apply uses: exact
    // values for standard and large communities, the logical RT/RO
    // identity for extended communities.
    let missing = match kind {
        CommunityKind::Standard => unremoved(
            &fixture
                .communities
                .iter()
                .copied()
                .filter(|value| !is_well_known_community(*value))
                .collect::<Vec<_>>(),
            &mods.communities_remove,
            |value| *value,
            |value| format!("{}:{}", value >> 16, value & 0xffff),
        ),
        CommunityKind::Ext => unremoved(
            &fixture.extended_communities,
            &mods.extended_communities_remove,
            |value| ext_community_identity(*value),
            ToString::to_string,
        ),
        CommunityKind::Large => unremoved(
            &fixture.large_communities,
            &mods.large_communities_remove,
            |value| *value,
            ToString::to_string,
        ),
        // The parser gives `removes` assertions a single kind.
        CommunityKind::Any => Ok(None),
    };
    let keyword = super::typeck::kind_keyword(kind);
    match missing {
        Ok(None) => None,
        Ok(Some(value)) => Some(format!(
            "expected community {value} to be removed (removes {keyword} *)"
        )),
        Err(()) => Some(format!("the fixture carries no {keyword} to remove")),
    }
}

/// The first fixture value absent from `removed`, rendered; `Err` when the
/// fixture has none, so a strip-all assertion is never vacuous.
fn unremoved<T, K: Eq + std::hash::Hash>(
    fixture: &[T],
    removed: &[T],
    identity: impl Fn(&T) -> K,
    render: impl Fn(&T) -> String,
) -> Result<Option<String>, ()> {
    if fixture.is_empty() {
        return Err(());
    }
    let removed: std::collections::HashSet<K> = removed.iter().map(&identity).collect();
    Ok(fixture
        .iter()
        .find(|value| !removed.contains(&identity(value)))
        .map(render))
}

fn lit_text(lit: &CommunityLit) -> String {
    match *lit {
        CommunityLit::Standard(value) => format!("{}:{}", value >> 16, value & 0xffff),
        CommunityLit::Large(lc) => {
            format!("{}:{}:{}", lc.global_admin, lc.local_data1, lc.local_data2)
        }
        CommunityLit::Ext {
            route_target,
            global,
            local,
            ipv4_admin,
        } => {
            let kind = if route_target { "RT" } else { "RO" };
            if ipv4_admin {
                format!("{kind}:{}:{local}", std::net::Ipv4Addr::from(global))
            } else {
                format!("{kind}:{global}:{local}")
            }
        }
        CommunityLit::ExtRaw(raw) => format!("0x{raw:016x}"),
    }
}

fn render_opt(value: Option<u32>) -> String {
    value.map_or_else(|| "none".to_string(), |v| v.to_string())
}

fn render_next_hop(action: Option<&NextHopAction>) -> String {
    match action {
        None => "none".to_string(),
        Some(NextHopAction::Self_) => "self".to_string(),
        Some(NextHopAction::Specific(addr)) => addr.to_string(),
    }
}
