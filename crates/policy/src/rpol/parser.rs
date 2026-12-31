//! Handwritten recursive-descent parser for `.rpol`.
//!
//! Error recovery: a failed top-level item skips to the next
//! `prefix-set`/`community-set`/`policy`/`test` keyword at brace depth
//! zero; a failed statement inside a policy skips to the next `term`,
//! `;`, or closing brace. This is enough to report several independent
//! errors per file in one pass.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, LargeCommunity, Prefix};

use crate::engine::{CommunityMatch, NextHopAction, PolicyAction, parse_community_match};

use crate::ir::ArithOp;

use crate::datasets::{DatasetData, DatasetKind, MAX_DATASET_RECORDS};
use crate::sets::{
    AsnMember, AsnSet, CommunityField, CommunityMember, CommunityPattern, CommunitySet, PrefixSet,
    PrefixSetEntry, check_length_bounds, split_community_members,
};

use super::ast::{
    ActionStmt, AsPathSetDef, AsnSetDef, CallArg, CallStmt, CmpOp, CommunityArg, CommunityKind,
    CommunityLit, CommunitySetDef, DatasetDecl, DatasetEntryAst, ElseBody, ExpectCall, ExpectDef,
    ExpectVerdict, Expr, FieldPath, FieldRoot, FnDef, FnLet, ForSource, ForStmt, IfBranch, IfStmt,
    NextHopArg, ParamType, PeerField, PolicyDef, PrefixEntryAst, PrefixSetDef, PrependAsArg, Rhs,
    RouteField, ScalarAttr, SourceFile, Stmt, TermDef, TestDatasetDef, TestDef, U32Arg,
    ValueExprAst, WithAssertion,
};
use super::diag::{Diagnostic, DiagnosticCode, MAX_DIAGNOSTICS, Span, Spanned};
use super::lexer::{Tok, Token, lex};

/// Parse a source file, returning the AST and its diagnostics (lex +
/// parse, at most [`MAX_DIAGNOSTICS`]). The AST contains every item that
/// parsed cleanly even when diagnostics are present, so the typechecker
/// can report further errors in the same run.
#[must_use]
pub fn parse(source: &str) -> (SourceFile, Vec<Diagnostic>) {
    parse_module(source, 0)
}

/// [`parse`] with spans attributed to module index `file` — the
/// multi-module (LAN-300) entry point used by the import resolver.
#[must_use]
pub fn parse_module(source: &str, file: u32) -> (SourceFile, Vec<Diagnostic>) {
    let (tokens, diags) = lex(source, file);
    let mut parser = Parser {
        src: source,
        tokens,
        pos: 0,
        file,
        diags,
    };
    let file = parser.source_file();
    (file, parser.diags)
}

struct Parser<'src> {
    src: &'src str,
    tokens: Vec<Token>,
    pos: usize,
    /// Module index for synthesized (EOF) spans.
    file: u32,
    diags: Vec<Diagnostic>,
}

/// Parse-failure marker; the diagnostic is already recorded.
struct Fail;

type PResult<T> = Result<T, Fail>;

/// Maximum expression nesting depth (LAN-184). Parenthesized groups,
/// `!`, and each `&&`/`||` chain fold all count toward it: chained
/// binary ops fold into a left-leaning AST whose depth the recursive
/// passes downstream of the parser (typecheck, lowering, `Drop`)
/// consume, so the parser — the only producer of user-shaped `Expr`
/// trees — bounds them all here. Generous for any human-written
/// config, far below stack limits; rpol files arrive via SIGHUP
/// overlay at runtime, so an unbounded recursion is a
/// daemon-crash-by-config.
const MAX_EXPR_DEPTH: u32 = 128;

impl Parser<'_> {
    // ── token plumbing ──────────────────────────────────────────────

    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.pos).copied()
    }

    fn peek_nth(&self, n: usize) -> Option<Token> {
        self.tokens.get(self.pos + n).copied()
    }

    fn at(&self, kind: Tok) -> bool {
        self.peek().is_some_and(|t| t.kind == kind)
    }

    fn bump(&mut self) -> Option<Token> {
        let token = self.peek();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn eat(&mut self, kind: Tok) -> Option<Token> {
        if self.at(kind) { self.bump() } else { None }
    }

    fn text(&self, token: Token) -> &str {
        &self.src[token.span.range()]
    }

    fn eof_span(&self) -> Span {
        let end = self.src.len();
        Span::in_file(end..end, self.file)
    }

    fn here(&self) -> Span {
        self.peek().map_or_else(|| self.eof_span(), |t| t.span)
    }

    /// Collect a diagnostic unless [`MAX_DIAGNOSTICS`] (lex diagnostics
    /// included) are already held.
    fn push_diag(&mut self, diag: Diagnostic) {
        if self.diags.len() < MAX_DIAGNOSTICS {
            self.diags.push(diag);
        }
    }

    fn error_expected(&mut self, what: &str) -> Fail {
        let (span, found) = match self.peek() {
            Some(token) => (token.span, token.kind.describe().to_string()),
            None => (self.eof_span(), "end of file".to_string()),
        };
        let mut diag = Diagnostic::coded(
            DiagnosticCode::Parse,
            span,
            format!("expected {what}, found {found}"),
            format!("expected {what} here"),
        );
        if let Some(note) = self.unexpected_token_hint() {
            diag = diag.with_note(note);
        }
        self.push_diag(diag);
        Fail
    }

    // Look back only on failure. An integer followed by an identifier can
    // be two legal statements, e.g. `set med 20 done`.
    fn unexpected_token_hint(&self) -> Option<&'static str> {
        let prev = self.tokens.get(self.pos.checked_sub(1)?)?;
        let token = self.peek()?;
        match (prev.kind, token.kind) {
            (Tok::Int, Tok::Ident) if prev.span.end == token.span.start => {
                Some("write a plain integer without a unit suffix; separate statements with `;`")
            }
            (Tok::InKw, Tok::PrefixLit) | (Tok::PrefixLit, Tok::GeKw | Tok::LeKw) => Some(
                "use `==` for an exact prefix or define `prefix-set nets { 192.0.2.0/24 le 32 }` \
                 and test `route.prefix in nets`",
            ),
            (Tok::AcceptKw, Tok::Ident | Tok::PrependKw)
                if self.pos >= 2 && self.tokens[self.pos - 2].kind == Tok::EqEq =>
            {
                Some("introduce test assertions with `with`, e.g. `expect p == accept with med 20`")
            }
            (Tok::StdCommunityLit | Tok::Int, Tok::Colon)
                if self
                    .peek_nth(1)
                    .is_some_and(|t| matches!(t.kind, Tok::PeerKw | Tok::RouteKw)) =>
            {
                Some(
                    "community fields cannot contain route or peer expressions; \
                     pass a community-set with concrete values for each peer and match with `in`",
                )
            }
            _ => None,
        }
    }

    fn expect(&mut self, kind: Tok, what: &str) -> PResult<Token> {
        if self.at(kind) {
            Ok(self.bump().expect("peeked"))
        } else {
            Err(self.error_expected(what))
        }
    }

    fn expect_ident(&mut self, what: &str) -> PResult<Spanned<String>> {
        let token = self.expect(Tok::Ident, what)?;
        Ok(Spanned::new(self.text(token).to_string(), token.span))
    }

    /// Skip tokens until one of `stops` at local brace depth zero (or
    /// EOF). A closing brace that would take the depth negative is
    /// consumed and resets to zero — it closed the enclosing block the
    /// error occurred in. `top_level` additionally stops at the
    /// top-level contextual `fn`, `dataset` and `as-path-set` identifiers
    /// (LAN-304) — they are not keyword tokens, so top-level recovery
    /// names them explicitly.
    ///
    /// At the diagnostic cap the compile fails anyway, so recovery skips
    /// to EOF and parsing ends instead of visiting every later bad region.
    fn recover_to(&mut self, stops: &[Tok], top_level: bool) {
        if self.diags.len() >= MAX_DIAGNOSTICS {
            self.pos = self.tokens.len();
            return;
        }
        let mut depth: u32 = 0;
        while let Some(token) = self.peek() {
            if depth == 0
                && (stops.contains(&token.kind)
                    || (top_level
                        && token.kind == Tok::Ident
                        && matches!(self.text(token), "fn" | "dataset" | "as-path-set")))
            {
                return;
            }
            self.pos += 1;
            match token.kind {
                Tok::LBrace => depth += 1,
                Tok::RBrace => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }

    // ── literal parsing ─────────────────────────────────────────────

    fn parse_u32_text(&mut self, text: &str, span: Span) -> PResult<u32> {
        text.parse::<u32>().map_err(|_| {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!("integer literal `{text}` does not fit in u32"),
                "out of range",
            ));
            Fail
        })
    }

    fn expect_u32(&mut self, what: &str) -> PResult<(u32, Span)> {
        let token = self.expect(Tok::Int, what)?;
        let text = self.text(token).to_string();
        Ok((self.parse_u32_text(&text, token.span)?, token.span))
    }

    /// One asn-set or ASN dataset member: an ASN, an inclusive range
    /// `a..b`, or `PRIVATE_AS`. A one-value range is the exact member.
    fn asn_member(&mut self) -> PResult<Spanned<AsnMember>> {
        const WHAT: &str = "an ASN (a u32 integer), an ASN range `a..b`, or `PRIVATE_AS`";
        let Some(token) = self.peek() else {
            return Err(self.error_expected(WHAT));
        };
        match token.kind {
            Tok::Int => {
                let (asn, span) = self.expect_u32(WHAT)?;
                Ok(Spanned::new(AsnMember::Exact(asn), span))
            }
            Tok::AsnRange => {
                self.bump();
                let text = self.text(token).to_string();
                let (lo, hi) = text.split_once("..").expect("the token holds `..`");
                let (lo, hi) = (
                    self.parse_u32_text(lo, token.span)?,
                    self.parse_u32_text(hi, token.span)?,
                );
                if lo > hi {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Parse,
                        token.span,
                        format!(
                            "invalid ASN range `{text}`: it is empty, because its low end \
                             exceeds its high end"
                        ),
                        "empty range",
                    ));
                    return Err(Fail);
                }
                let member = if lo == hi {
                    AsnMember::Exact(lo)
                } else {
                    AsnMember::Range { lo, hi }
                };
                Ok(Spanned::new(member, token.span))
            }
            Tok::Ident if self.text(token) == "PRIVATE_AS" => {
                self.bump();
                Ok(Spanned::new(AsnMember::PrivateAs, token.span))
            }
            _ => Err(self.error_expected(WHAT)),
        }
    }

    /// `u32` argument position: integer literal or parameter name.
    fn u32_arg(&mut self, what: &str) -> PResult<U32Arg> {
        match self.peek().map(|t| t.kind) {
            Some(Tok::Int) => {
                let (value, span) = self.expect_u32(what)?;
                Ok(U32Arg::Lit(value, span))
            }
            Some(Tok::Ident) => Ok(U32Arg::Param(self.expect_ident(what)?)),
            _ => Err(self.error_expected(what)),
        }
    }

    fn parse_prefix_text(&mut self, text: &str, span: Span) -> PResult<Prefix> {
        let fail = |parser: &mut Self, detail: &str| {
            parser.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!("invalid prefix `{text}`: {detail}"),
                "invalid prefix",
            ));
            Fail
        };
        let Some((addr, len)) = text.split_once('/') else {
            return Err(fail(self, "missing `/length`"));
        };
        let Ok(len) = len.parse::<u8>() else {
            return Err(fail(self, "invalid prefix length"));
        };
        let prefix = if let Ok(v4) = addr.parse::<Ipv4Addr>() {
            if len > 32 {
                return Err(fail(self, "IPv4 prefix length exceeds 32"));
            }
            let canonical = Ipv4Prefix::new(v4, len);
            if canonical.addr != v4 {
                return Err(fail(
                    self,
                    &format!("host bits set beyond /{len} (did you mean {canonical}?)"),
                ));
            }
            Prefix::V4(canonical)
        } else if let Ok(v6) = addr.parse::<Ipv6Addr>() {
            if len > 128 {
                return Err(fail(self, "IPv6 prefix length exceeds 128"));
            }
            let canonical = Ipv6Prefix::new(v6, len);
            if canonical.addr != v6 {
                return Err(fail(
                    self,
                    &format!("host bits set beyond /{len} (did you mean {canonical}?)"),
                ));
            }
            Prefix::V6(canonical)
        } else {
            return Err(fail(self, "invalid address"));
        };
        Ok(prefix)
    }

    fn expect_prefix(&mut self) -> PResult<(Prefix, Span)> {
        let token = self.expect(Tok::PrefixLit, "a prefix (e.g. `10.0.0.0/8`)")?;
        let text = self.text(token).to_string();
        Ok((self.parse_prefix_text(&text, token.span)?, token.span))
    }

    fn expect_ip(&mut self, what: &str) -> PResult<(IpAddr, Span)> {
        let token = match self.peek().map(|t| t.kind) {
            Some(Tok::Ipv4Lit | Tok::Ipv6Lit) => self.bump().expect("peeked"),
            _ => return Err(self.error_expected(what)),
        };
        let text = self.text(token).to_string();
        let Ok(addr) = text.parse::<IpAddr>() else {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                token.span,
                format!("invalid IP address `{text}`"),
                "invalid address",
            ));
            return Err(Fail);
        };
        Ok((addr, token.span))
    }

    /// `with prepend as ASN COUNT`: COUNT copies of ASN, the count 1-255.
    fn prepend_count_assertion(&mut self) -> PResult<WithAssertion> {
        self.expect(Tok::AsKw, "`as` or a quoted ASN sequence")?;
        let (asn, _) = self.expect_u32("an ASN")?;
        let (count, span) = self.expect_u32("a prepend count")?;
        if count == 0 || count > 255 {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!("prepend count {count} out of range"),
                "must be 1-255",
            ));
            return Err(Fail);
        }
        Ok(WithAssertion::Prepend(asn, count))
    }

    /// `with prepend "666.5 666.5 2.5"`: the whole prepended sequence.
    fn prepend_path_assertion(&mut self) -> PResult<WithAssertion> {
        let path = self.expect_str("the prepended ASNs")?;
        match parse_prepend_path(&path.node) {
            Ok(asns) => Ok(WithAssertion::PrependPath(asns)),
            Err(reason) => {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Parse,
                    path.span,
                    format!("invalid prepend sequence: {reason}"),
                    "expected ASNs such as \"666.5 666.5 2.5\"",
                ));
                Err(Fail)
            }
        }
    }

    fn expect_str(&mut self, what: &str) -> PResult<Spanned<String>> {
        let token = self.expect(Tok::Str, what)?;
        let raw = self.text(token);
        // Strip quotes; unescape `\"` and `\\` (the only escapes).
        let inner = &raw[1..raw.len() - 1];
        let value = inner.replace("\\\"", "\"").replace("\\\\", "\\");
        Ok(Spanned::new(value, token.span))
    }

    /// A community literal of any kind, including well-known names
    /// (`NO_EXPORT`, `BLACKHOLE`, …).
    fn community_lit(&mut self) -> PResult<Spanned<CommunityLit>> {
        let Some(token) = self.peek() else {
            return Err(self.error_expected("a community literal"));
        };
        let text = self.text(token).to_string();
        let span = token.span;
        let lit = match token.kind {
            Tok::StdCommunityLit => {
                self.bump();
                let (asn, value) = text.split_once(':').expect("token shape");
                let asn: u32 = self.parse_u32_text(asn, span)?;
                let value: u32 = self.parse_u32_text(value, span)?;
                if asn > u32::from(u16::MAX) || value > u32::from(u16::MAX) {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Parse,
                        span,
                        format!("invalid standard community `{text}`: both parts must fit in u16"),
                        "part exceeds 65535",
                    ).with_note(
                        "for 4-byte ASNs use a large community (`asn:local1:local2`) or an extended community (`RT:asn:value`)",
                    ));
                    return Err(Fail);
                }
                CommunityLit::Standard((asn << 16) | value)
            }
            Tok::LargeCommunityLit => {
                self.bump();
                let body = text.strip_prefix("LC:").unwrap_or(&text);
                let mut parts = body.splitn(3, ':');
                let global_admin = self.parse_u32_text(parts.next().expect("token shape"), span)?;
                let local_data1 = self.parse_u32_text(parts.next().expect("token shape"), span)?;
                let local_data2 = self.parse_u32_text(parts.next().expect("token shape"), span)?;
                CommunityLit::Large(LargeCommunity {
                    global_admin,
                    local_data1,
                    local_data2,
                })
            }
            Tok::ExtCommunityLit => {
                self.bump();
                self.ext_community_lit(&text, span)?
            }
            Tok::Ident => {
                // Well-known community names (standard and extended)
                // share the TOML frontend's alias table via
                // `parse_community_match`.
                let well_known = is_well_known_alias(&text);
                match parse_community_match(&text) {
                    Ok(CommunityMatch::Standard { value }) if well_known => {
                        self.bump();
                        CommunityLit::Standard(value)
                    }
                    Ok(CommunityMatch::ExactExt(raw)) if well_known => {
                        self.bump();
                        CommunityLit::ExtRaw(raw)
                    }
                    _ => {
                        return Err(self.error_expected(
                            "a community literal (`65000:100`, `65000:1:2`, `RT:65001:100`, or a well-known name like `NO_EXPORT` or `OV_INVALID`)",
                        ));
                    }
                }
            }
            Tok::CommunityPattern
            | Tok::LargeCommunityWildcard
            | Tok::LargeCommunityAllWildcard => {
                let field = if text.starts_with("RT:") || text.starts_with("RO:") {
                    "ext-communities"
                } else if text.matches(':').count() >= 2 {
                    "large-communities"
                } else {
                    "communities"
                };
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Parse,
                        span,
                        format!("community pattern `{text}` is not a community value"),
                        "a pattern matches values, not a single literal",
                    )
                    .with_note(format!(
                        "make it a member of a `community-set` and test with `in`: \
                         `community-set tagged {{ {text} }}` then `route.{field} in tagged`"
                    )),
                );
                return Err(Fail);
            }
            _ => {
                return Err(self.error_expected(
                    "a community literal (`65000:100`, `65000:1:2`, `RT:65001:100`, or a well-known name like `NO_EXPORT`)",
                ));
            }
        };
        Ok(Spanned::new(lit, span))
    }

    /// A `community-set` or dataset member: a community literal, or a
    /// pattern (`65000:*`, `*:666`, `65000:100..199`, `PRIVATE_AS:*`,
    /// `65000:1..9:*`, `RT:65000:*`).
    fn community_member(&mut self) -> PResult<Spanned<CommunityMember>> {
        let Some(token) = self.peek() else {
            return Err(self.error_expected("a community literal or pattern"));
        };
        if !matches!(
            token.kind,
            Tok::CommunityPattern | Tok::LargeCommunityWildcard | Tok::LargeCommunityAllWildcard
        ) {
            let lit = self.community_lit()?;
            return Ok(Spanned::new(
                CommunityMember::Exact(lit.node.to_match()),
                lit.span,
            ));
        }
        self.bump();
        let text = self.text(token).to_string();
        let span = token.span;
        let (prefix, body) = match text.split_at_checked(3) {
            Some((prefix @ ("RT:" | "RO:" | "LC:"), body)) => (prefix, body),
            _ => ("", text.as_str()),
        };
        let parts: Vec<&str> = body.split(':').collect();
        let half = u32::from(u16::MAX);
        let member = match (prefix, parts.as_slice()) {
            ("RT:" | "RO:", [global, local]) => {
                let (global, ipv4_admin) = match global.parse::<Ipv4Addr>() {
                    Ok(v4) => (CommunityField::exact(u32::from(v4)), true),
                    Err(_) => (self.pattern_field(global, u32::MAX, &text, span)?, false),
                };
                let local = self.pattern_field(local, u32::MAX, &text, span)?;
                self.check_ext_pattern_width(global, ipv4_admin, local, &text, span)?;
                let target = prefix == "RT:";
                match (global.fixed(), local.fixed()) {
                    // `RT:65000:5..5` is an exact member after all.
                    (Some(global), Some(local)) if target => {
                        CommunityMember::Exact(CommunityMatch::RouteTarget { global, local })
                    }
                    (Some(global), Some(local)) => {
                        CommunityMember::Exact(CommunityMatch::RouteOrigin { global, local })
                    }
                    _ if target => {
                        CommunityMember::Pattern(Box::new(CommunityPattern::RouteTarget {
                            global,
                            local,
                        }))
                    }
                    _ => CommunityMember::Pattern(Box::new(CommunityPattern::RouteOrigin {
                        global,
                        local,
                    })),
                }
            }
            ("" | "LC:", [global, data1, data2]) => {
                let global_admin = self.pattern_field(global, u32::MAX, &text, span)?;
                let local_data1 = self.pattern_field(data1, u32::MAX, &text, span)?;
                let local_data2 = self.pattern_field(data2, u32::MAX, &text, span)?;
                match (
                    global_admin.fixed(),
                    local_data1.fixed(),
                    local_data2.fixed(),
                ) {
                    (Some(global_admin), Some(local_data1), Some(local_data2)) => {
                        CommunityMember::Exact(CommunityMatch::LargeCommunity {
                            global_admin,
                            local_data1,
                            local_data2,
                        })
                    }
                    _ => CommunityMember::Pattern(Box::new(CommunityPattern::Large {
                        global_admin,
                        local_data1,
                        local_data2,
                    })),
                }
            }
            ("", [asn, value]) => {
                let asn = self.pattern_field(asn, half, &text, span)?;
                let value = self.pattern_field(value, half, &text, span)?;
                match (asn.fixed(), value.fixed()) {
                    (Some(asn), Some(value)) => CommunityMember::Exact(CommunityMatch::Standard {
                        value: (asn << 16) | value,
                    }),
                    _ => CommunityMember::Pattern(Box::new(CommunityPattern::Standard {
                        asn,
                        value,
                    })),
                }
            }
            _ => unreachable!("the CommunityPattern token has two or three fields"),
        };
        Ok(Spanned::new(member, span))
    }

    /// One community-pattern field: a number, `*`, `a..b` (inclusive),
    /// or `PRIVATE_AS`, each bounded by `max` (65535 for a standard half).
    fn pattern_field(
        &mut self,
        field: &str,
        max: u32,
        text: &str,
        span: Span,
    ) -> PResult<CommunityField> {
        match field {
            "*" => return Ok(CommunityField::Range { lo: 0, hi: max }),
            "PRIVATE_AS" => return Ok(CommunityField::PrivateAs),
            _ => {}
        }
        let (lo, hi) = field.split_once("..").unwrap_or((field, field));
        let (lo, hi) = (
            self.parse_u32_text(lo, span)?,
            self.parse_u32_text(hi, span)?,
        );
        let problem = if hi > max {
            Some(("value out of range", format!("`{field}` exceeds {max}")))
        } else if lo > hi {
            Some((
                "empty range",
                format!("`{field}` is empty: its low end exceeds its high end"),
            ))
        } else {
            None
        };
        if let Some((label, reason)) = problem {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!("invalid community pattern `{text}`: {reason}"),
                label,
            ));
            return Err(Fail);
        }
        Ok(CommunityField::Range { lo, hi })
    }

    /// RFC 4360, as for the exact literal: IPv4-admin and 4-octet-AS
    /// encodings carry a 2-octet local administrator, so an RT/RO pattern
    /// whose every global needs one of them and whose every local exceeds
    /// 65535 can never match.
    fn check_ext_pattern_width(
        &mut self,
        global: CommunityField,
        ipv4_admin: bool,
        local: CommunityField,
        text: &str,
        span: Span,
    ) -> PResult<()> {
        let half = u32::from(u16::MAX);
        if (ipv4_admin || global.min() > half) && local.min() > half {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!(
                    "invalid extended community `{text}`: local administrator exceeds 65535 for {} global admin",
                    if ipv4_admin { "an IPv4" } else { "a 4-octet-AS" }
                ),
                "local admin out of range",
            ));
            return Err(Fail);
        }
        Ok(())
    }

    /// The [`crate::sets::MAX_COMMUNITY_PATTERN_SCAN`] bound for one set's members.
    fn check_pattern_scan<'m>(
        &mut self,
        members: impl IntoIterator<Item = &'m CommunityMember>,
        name: &Spanned<String>,
    ) {
        let (_, patterns) = split_community_members(members);
        if patterns.is_empty() {
            return;
        }
        if let Err(reason) = CommunitySet::with_patterns([], patterns).check_pattern_scan() {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Parse,
                    name.span,
                    format!(
                        "community set `{}` has too many patterns: {reason}",
                        name.node
                    ),
                    "pattern scan limit exceeded",
                )
                .with_note(
                    "patterns are bucketed by a fixed ASN, value, or global administrator, \
                     and the rest are compared against every community; split the set",
                ),
            );
        }
    }

    fn ext_community_lit(&mut self, text: &str, span: Span) -> PResult<CommunityLit> {
        if let Some(color) = text.strip_prefix("COLOR:") {
            // RFC 9012 §4.3: transitive opaque, zero flags, four-octet color.
            let value = self.parse_u32_text(color, span)?;
            return Ok(CommunityLit::ExtRaw(
                0x030b_0000_0000_0000 | u64::from(value),
            ));
        }
        if let Some(body) = text.strip_prefix("LB:") {
            let (admin, rate) = body.split_once(':').expect("token shape");
            let asn = admin.parse::<u16>().map_err(|_| {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Parse,
                    span,
                    "link bandwidth ASN exceeds 65535; RFC 10005 recommends AS_TRANS (23456) for larger ASNs",
                    "two-octet ASN required",
                ));
                Fail
            })?;
            let bytes = rate.parse::<u64>().map_err(|_| {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Parse,
                    span,
                    "link bandwidth in bytes per second does not fit in u64",
                    "out of range",
                ));
                Fail
            })?;
            #[expect(
                clippy::cast_precision_loss,
                reason = "RFC 10005 encodes bytes/s rounded to binary32"
            )]
            let value = rustbgpd_wire::ExtendedCommunity::link_bandwidth(asn, bytes as f32);
            return Ok(CommunityLit::ExtRaw(value.as_u64()));
        }
        if text.starts_with("0x") {
            return crate::extcomm::parse(text)
                .map(CommunityLit::ExtRaw)
                .ok_or_else(|| {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Parse,
                        span,
                        "raw extended community requires exactly 16 hex digits after `0x`",
                        "expected eight wire octets",
                    ));
                    Fail
                });
        }
        let route_target = text.starts_with("RT:");
        let body = &text[3..];
        let (admin, local) = body.split_once(':').expect("token shape");
        let local = self.parse_u32_text(local, span)?;
        let (global, ipv4_admin) = if let Ok(v4) = admin.parse::<Ipv4Addr>() {
            (u32::from(v4), true)
        } else {
            (self.parse_u32_text(admin, span)?, false)
        };
        // RFC 4360 encodings: IPv4-admin and 4-octet-AS forms carry a
        // 2-octet local administrator.
        if (ipv4_admin || global > u32::from(u16::MAX)) && local > u32::from(u16::MAX) {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!(
                    "invalid extended community `{text}`: local administrator exceeds 65535 for {} global admin",
                    if ipv4_admin { "an IPv4" } else { "a 4-octet-AS" }
                ),
                "local admin out of range",
            ));
            return Err(Fail);
        }
        Ok(CommunityLit::Ext {
            route_target,
            global,
            local,
            ipv4_admin,
        })
    }

    // ── top level ───────────────────────────────────────────────────

    const TOP_LEVEL: &'static [Tok] = &[
        Tok::PrefixSetKw,
        Tok::CommunitySetKw,
        Tok::AsnSetKw,
        Tok::PolicyKw,
        Tok::TestKw,
    ];

    fn source_file(&mut self) -> SourceFile {
        let mut file = SourceFile::default();
        while let Some(token) = self.peek() {
            let result = match token.kind {
                Tok::PrefixSetKw => self.prefix_set_def().map(|def| file.prefix_sets.push(def)),
                Tok::CommunitySetKw => self
                    .community_set_def()
                    .map(|def| file.community_sets.push(def)),
                Tok::AsnSetKw => self.asn_set_def().map(|def| file.asn_sets.push(def)),
                Tok::Ident if self.text(token) == "as-path-set" => {
                    self.as_path_set_def().map(|def| file.as_path_sets.push(def))
                }
                Tok::PolicyKw => self.policy_def().map(|def| file.policies.push(def)),
                Tok::TestKw => self.test_def().map(|def| file.tests.push(def)),
                // Top-level contextual `fn` (LAN-304, ADR-0103
                // Decision 2.2): top level previously admitted no bare
                // identifier, so consuming it is purely additive — a
                // set or policy named `fn` keeps working (those appear
                // after their own keyword).
                Tok::Ident if self.text(token) == "fn" => {
                    self.fn_def().map(|def| file.fns.push(def))
                }
                // Top-level contextual `import` (LAN-300, ADR-0103
                // Decision 2.2): same additive footing as `fn` — top
                // level never admitted a bare identifier, so a set or
                // policy named `import` keeps working.
                Tok::Ident if self.text(token) == "import" => {
                    self.import_def().map(|path| file.imports.push(path))
                }
                // Top-level contextual `dataset` (LAN-305, ADR-0103
                // Decision 2.2): same additive footing as `fn` and
                // `import` — a set or policy named `dataset` keeps
                // working.
                Tok::Ident if self.text(token) == "dataset" => {
                    self.dataset_decl().map(|decl| file.datasets.push(decl))
                }
                _ => Err(self.error_expected(
                    "a top-level item (`import`, `prefix-set`, `community-set`, `asn-set`, `as-path-set`, `dataset`, `fn`, `policy`, or `test`)",
                )),
            };
            if result.is_err() {
                // Ensure progress even when the failing token IS a
                // top-level keyword (e.g. `policy` missing its name).
                if self.peek().map(|t| t.kind) == Some(token.kind) && self.here() == token.span {
                    self.pos += 1;
                }
                self.recover_to(Self::TOP_LEVEL, true);
            }
        }
        file
    }

    /// `import "relative/path.rpol"` (LAN-300). The parser records the
    /// declaration; resolution — path handling, cycle/budget checks,
    /// and the merge — happens in [`super::modules`].
    fn import_def(&mut self) -> PResult<Spanned<String>> {
        self.bump(); // the contextual `import` identifier
        // No terminator: top-level items are self-delimiting, like the
        // brace-block definitions.
        self.expect_str("a quoted import path (`import \"lib/common.rpol\"`)")
    }

    fn prefix_set_def(&mut self) -> PResult<PrefixSetDef> {
        self.expect(Tok::PrefixSetKw, "`prefix-set`")?;
        let name = self.expect_ident("a set name")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut entries = Vec::new();
        while !self.at(Tok::RBrace) {
            entries.push(self.prefix_entry()?);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        self.expect(Tok::RBrace, "`}` or `,` and another prefix")?;
        Ok(PrefixSetDef { name, entries })
    }

    /// One prefix-set member: `<prefix> [ge N] [le N]` — shared by set
    /// definitions, `test` dataset overrides, and the dataset file
    /// format (LAN-305: one literal grammar everywhere).
    fn prefix_entry(&mut self) -> PResult<PrefixEntryAst> {
        let (prefix, mut span) = self.expect_prefix()?;
        let mut ge = None;
        let mut le = None;
        if self.eat(Tok::GeKw).is_some() {
            let (value, value_span) = self.expect_u32("a prefix length after `ge`")?;
            ge = Some(self.prefix_len_bound(prefix, value, value_span)?);
            span = span.to(value_span);
        }
        if self.eat(Tok::LeKw).is_some() {
            let (value, value_span) = self.expect_u32("a prefix length after `le`")?;
            le = Some(self.prefix_len_bound(prefix, value, value_span)?);
            span = span.to(value_span);
        }
        if let Err(reason) = check_length_bounds(prefix.prefix_len(), address_bits(prefix), ge, le)
        {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                reason,
                "cannot match",
            ));
            return Err(Fail);
        }
        Ok(PrefixEntryAst { prefix, ge, le })
    }

    /// `dataset <kind> NAME` (LAN-305): a declaration-only top-level
    /// item — kind and name for the compiler, content from the file
    /// the daemon config binds the name to. Self-delimiting like
    /// `import`.
    fn dataset_decl(&mut self) -> PResult<DatasetDecl> {
        self.bump(); // the contextual `dataset` identifier
        let kind_token = self.peek();
        let kind = match kind_token.map(|t| t.kind) {
            Some(Tok::PrefixSetKw) => DatasetKind::Prefix,
            Some(Tok::AsnSetKw) => DatasetKind::Asn,
            Some(Tok::CommunitySetKw) => DatasetKind::Community,
            _ => {
                return Err(self.error_expected(
                    "a dataset kind (`prefix-set`, `asn-set`, or `community-set`)",
                ));
            }
        };
        let kind_span = kind_token.expect("peeked above").span;
        self.bump();
        let name = self.expect_ident("a dataset name")?;
        Ok(DatasetDecl {
            name,
            kind,
            kind_span,
        })
    }

    /// One `test`-block dataset override member (LAN-305). The literal
    /// forms are token-distinguishable; kind agreement with the
    /// declared dataset is a typecheck concern.
    fn dataset_entry(&mut self) -> PResult<Spanned<DatasetEntryAst>> {
        let Some(token) = self.peek() else {
            return Err(self.error_expected("a dataset member"));
        };
        match token.kind {
            Tok::PrefixLit => {
                let start = token.span;
                let entry = self.prefix_entry()?;
                Ok(Spanned::new(DatasetEntryAst::Prefix(entry), start))
            }
            Tok::Int | Tok::AsnRange => {
                let member = self.asn_member()?;
                Ok(Spanned::new(DatasetEntryAst::Asn(member.node), member.span))
            }
            // Not a community name: the private-use ASN ranges.
            Tok::Ident if self.text(token) == "PRIVATE_AS" => {
                let member = self.asn_member()?;
                Ok(Spanned::new(DatasetEntryAst::Asn(member.node), member.span))
            }
            Tok::StdCommunityLit
            | Tok::LargeCommunityLit
            | Tok::ExtCommunityLit
            | Tok::CommunityPattern
            | Tok::LargeCommunityWildcard
            | Tok::LargeCommunityAllWildcard
            | Tok::Ident => {
                let member = self.community_member()?;
                Ok(Spanned::new(
                    DatasetEntryAst::Community(member.node),
                    member.span,
                ))
            }
            _ => Err(self.error_expected(
                "a dataset member (a prefix entry, an ASN, or a community literal)",
            )),
        }
    }

    /// `dataset NAME { members }` inside a `test` block (LAN-305).
    fn test_dataset_def(&mut self) -> PResult<TestDatasetDef> {
        self.bump(); // the contextual `dataset` identifier
        let name = self.expect_ident("a dataset name")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut entries = Vec::new();
        while !self.at(Tok::RBrace) {
            entries.push(self.dataset_entry()?);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        self.expect(Tok::RBrace, "`}` or `,` and another member")?;
        self.check_pattern_scan(
            entries.iter().filter_map(|entry| match &entry.node {
                DatasetEntryAst::Community(member) => Some(member),
                _ => None,
            }),
            &name,
        );
        Ok(TestDatasetDef { name, entries })
    }

    fn prefix_len_bound(&mut self, prefix: Prefix, value: u32, span: Span) -> PResult<u8> {
        let max = u32::from(address_bits(prefix));
        if value > max {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                span,
                format!("prefix length bound {value} exceeds {max}"),
                "out of range",
            ));
            return Err(Fail);
        }
        Ok(u8::try_from(value).expect("bounded above"))
    }

    fn community_set_def(&mut self) -> PResult<CommunitySetDef> {
        self.expect(Tok::CommunitySetKw, "`community-set`")?;
        let name = self.expect_ident("a set name")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut entries = Vec::new();
        while !self.at(Tok::RBrace) {
            entries.push(self.community_member()?);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        self.expect(Tok::RBrace, "`}` or `,` and another community")?;
        self.check_pattern_scan(entries.iter().map(|entry| &entry.node), &name);
        Ok(CommunitySetDef { name, entries })
    }

    fn as_path_set_def(&mut self) -> PResult<AsPathSetDef> {
        self.bump();
        let name = self.expect_ident("a set name")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut entries = Vec::new();
        while !self.at(Tok::RBrace) {
            entries.push(self.expect_str("a quoted AS-path regex")?);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        self.expect(Tok::RBrace, "`}` or `,` and another AS-path regex")?;
        Ok(AsPathSetDef {
            name,
            entries,
            compiled: std::sync::OnceLock::new(),
        })
    }

    fn asn_set_def(&mut self) -> PResult<AsnSetDef> {
        self.expect(Tok::AsnSetKw, "`asn-set`")?;
        let name = self.expect_ident("a set name")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut entries = Vec::new();
        while !self.at(Tok::RBrace) {
            // Out-of-range literals get a "does not fit in u32"
            // diagnostic — ASNs are u32, never 16-bit-truncated.
            entries.push(self.asn_member()?);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        self.expect(Tok::RBrace, "`}` or `,` and another ASN")?;
        Ok(AsnSetDef { name, entries })
    }

    // ── functions (LAN-304) ─────────────────────────────────────────

    /// `fn NAME(param: u32, ...) -> u32 { lets… result }`; the caller
    /// has peeked the contextual `fn` identifier. Bodies are
    /// expression-shaped — `let` bindings then exactly one result
    /// expression (the last-expression rule; there is no `return`) —
    /// so nothing here joins the expression recursion cycle
    /// (`value_expr` runs with a fresh depth, as everywhere else).
    fn fn_def(&mut self) -> PResult<FnDef> {
        self.bump().expect("caller peeked `fn`");
        let name = self.expect_ident("a function name")?;
        self.expect(Tok::LParen, "`(` and the parameter list")?;
        let mut params = Vec::new();
        while !self.at(Tok::RParen) {
            let param = self.expect_ident("a parameter name")?;
            self.expect(Tok::Colon, "`:` and the parameter type")?;
            self.expect(Tok::U32Kw, "`u32` (the only parameter type)")?;
            params.push(param);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        self.expect(Tok::RParen, "`)`")?;
        self.expect(
            Tok::Arrow,
            "`->` (functions declare their return type: `-> u32`)",
        )?;
        self.expect(Tok::U32Kw, "`u32` (the only return type)")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut lets = Vec::new();
        while let Some(token) = self.peek()
            && token.kind == Tok::Ident
            && self.text(token) == "let"
            && self.peek_nth(1).is_some_and(|next| next.kind == Tok::Ident)
        {
            self.bump();
            let let_name = self.expect_ident("a binding name")?;
            self.expect(Tok::Eq, "`=` (`let <name> = <value expression>`)")?;
            let init = self.value_expr(0, &mut 0)?;
            self.eat(Tok::Semi);
            lets.push(FnLet {
                name: let_name,
                init,
            });
        }
        // Statements are policy-term territory: a typed diagnostic
        // beats "expected a u32 value" when someone reaches for them.
        if let Some(token) = self.peek()
            && (matches!(
                token.kind,
                Tok::AcceptKw
                    | Tok::RejectKw
                    | Tok::SetKw
                    | Tok::AddKw
                    | Tok::RemoveKw
                    | Tok::PrependKw
                    | Tok::IfKw
            ) || (token.kind == Tok::Ident
                && self.text(token) == "for"
                && self.peek_nth(1).is_some_and(|next| next.kind == Tok::Ident)))
        {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Parse,
                    token.span,
                    "functions compute a value; they cannot execute statements",
                    "not allowed in a function body",
                )
                .with_note(
                    "a function body is `let` bindings followed by one result expression — \
                     verdicts, `set`/`add`/`remove`/`prepend`, `if`, and `for` live in policy \
                     terms",
                ),
            );
            return Err(Fail);
        }
        let result = self.value_expr(0, &mut 0)?;
        self.eat(Tok::Semi);
        self.expect(
            Tok::RBrace,
            "`}` (a function body ends with one result expression)",
        )?;
        Ok(FnDef {
            name,
            params,
            lets,
            result,
        })
    }

    // ── policies ────────────────────────────────────────────────────

    /// A policy parameter type: `u32`, `prefix-set`, `community-set`,
    /// `asn-set`, `community` or `ip`.
    fn param_type(&mut self) -> PResult<ParamType> {
        const EXPECTED: &str =
            "a parameter type (`u32`, `prefix-set`, `community-set`, `asn-set`, `community`, `ip`)";
        let Some(token) = self.peek() else {
            return Err(self.error_expected(EXPECTED));
        };
        let ty = match token.kind {
            Tok::U32Kw => ParamType::U32,
            Tok::PrefixSetKw => ParamType::PrefixSet,
            Tok::CommunitySetKw => ParamType::CommunitySet,
            Tok::AsnSetKw => ParamType::AsnSet,
            Tok::Ident if self.text(token) == "community" => ParamType::Community,
            Tok::Ident if self.text(token) == "ip" => ParamType::Ip,
            _ => return Err(self.error_expected(EXPECTED)),
        };
        self.bump();
        Ok(ty)
    }

    /// One argument of a policy reference (`apply(p(...))`, `expect`): an
    /// integer, a name, a standard community or an IP address. Its type is
    /// checked against the callee's parameters.
    fn call_arg(&mut self) -> PResult<Spanned<CallArg>> {
        const EXPECTED: &str = "an argument (an integer, a set name, a community such as `65000:100`, or an IP address)";
        match self.peek().map(|t| t.kind) {
            Some(Tok::Int) => {
                let (value, span) = self.expect_u32(EXPECTED)?;
                Ok(Spanned::new(CallArg::Int(value), span))
            }
            Some(Tok::Ident) => {
                // A well-known name is that community; no set or parameter
                // can take one (the typechecker reserves them).
                if let Some(token) = self.peek()
                    && self.is_well_known_community(token)
                {
                    let lit = self.community_lit()?;
                    let CommunityLit::Standard(value) = lit.node else {
                        let message = format!(
                            "`{}` is an extended community; an argument takes a standard community",
                            self.text(token)
                        );
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Parse,
                            lit.span,
                            message,
                            "not a standard community",
                        ));
                        return Err(Fail);
                    };
                    return Ok(Spanned::new(CallArg::Community(value), lit.span));
                }
                let name = self.expect_ident(EXPECTED)?;
                Ok(Spanned::new(CallArg::Name(name.node), name.span))
            }
            Some(Tok::StdCommunityLit) => {
                let lit = self.community_lit()?;
                let CommunityLit::Standard(value) = lit.node else {
                    unreachable!("a standard-community token lexes as a standard literal")
                };
                Ok(Spanned::new(CallArg::Community(value), lit.span))
            }
            Some(Tok::Ipv4Lit | Tok::Ipv6Lit) => {
                let (addr, span) = self.expect_ip(EXPECTED)?;
                Ok(Spanned::new(CallArg::Ip(addr), span))
            }
            _ => Err(self.error_expected(EXPECTED)),
        }
    }

    fn policy_def(&mut self) -> PResult<PolicyDef> {
        self.expect(Tok::PolicyKw, "`policy`")?;
        let name = self.expect_ident("a policy name")?;
        let mut params = Vec::new();
        let mut param_types = Vec::new();
        if self.eat(Tok::LParen).is_some() {
            while !self.at(Tok::RParen) {
                let param = self.expect_ident("a parameter name")?;
                self.expect(Tok::Colon, "`:` and the parameter type")?;
                param_types.push(self.param_type()?);
                params.push(param);
                if self.eat(Tok::Comma).is_none() {
                    break;
                }
            }
            self.expect(Tok::RParen, "`)`")?;
        }
        self.expect(Tok::LBrace, "`{`")?;
        let mut default_action = None;
        let mut terms = Vec::new();
        while !self.at(Tok::RBrace) {
            let item = if self
                .peek()
                .is_some_and(|t| t.kind == Tok::Ident && self.text(t) == "default-action")
            {
                let span = self.bump().expect("peeked").span;
                if default_action.is_some() || !terms.is_empty() {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Parse,
                        span,
                        "`default-action` is allowed at most once, before all terms",
                        "move a single default declaration before the first term",
                    ));
                }
                let action = match self.peek().map(|t| t.kind) {
                    Some(Tok::AcceptKw) => Some(PolicyAction::Permit),
                    Some(Tok::RejectKw) => Some(PolicyAction::Deny),
                    _ => None,
                };
                if let Some(action) = action {
                    self.bump();
                    self.eat(Tok::Semi);
                    default_action.get_or_insert(Spanned::new(action, span));
                    Ok(())
                } else {
                    Err(self.error_expected("`accept` or `reject` after `default-action`"))
                }
            } else {
                self.term_def().map(|term| terms.push(term))
            };
            if item.is_err() {
                self.recover_to(&[Tok::TermKw, Tok::RBrace], false);
                if self.peek().is_none() {
                    return Err(Fail);
                }
            }
        }
        self.expect(Tok::RBrace, "`}`")?;
        Ok(PolicyDef {
            name,
            params,
            param_types,
            default_action,
            terms,
        })
    }

    fn term_def(&mut self) -> PResult<TermDef> {
        self.expect(Tok::TermKw, "`term` (policy bodies are named terms)")?;
        let name = self.expect_ident("a term name")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut stmts = Vec::new();
        while !self.at(Tok::RBrace) {
            if let Ok(stmt) = self.stmt(0) {
                stmts.push(stmt);
            } else {
                self.recover_to(&[Tok::Semi, Tok::RBrace, Tok::TermKw], false);
                if self.eat(Tok::Semi).is_none() {
                    break;
                }
            }
        }
        self.expect(Tok::RBrace, "`}`")?;
        Ok(TermDef { name, stmts })
    }

    /// `depth` counts `for`-loop nesting — the only construct through
    /// which statements recurse (LAN-303). Capped at [`MAX_EXPR_DEPTH`]
    /// so an adversarial file cannot overflow the parse (and every
    /// downstream) recursion; the typechecker enforces the much
    /// smaller semantic nesting cap with a better diagnostic.
    fn stmt(&mut self, depth: u32) -> PResult<Stmt> {
        if self.at(Tok::IfKw) {
            return Ok(Stmt::If(self.if_stmt(depth)?));
        }
        // Statement-initial contextual `for` (LAN-303, ADR-0103
        // Decision 2.2): like `let`, statement position admits no
        // other bare identifier, so consuming it is purely additive.
        if let Some(token) = self.peek()
            && token.kind == Tok::Ident
            && self.text(token) == "for"
        {
            return Ok(Stmt::For(self.for_stmt(depth)?));
        }
        if self.at(Tok::ApplyKw) {
            let call = self.call_stmt()?;
            self.eat(Tok::Semi);
            return Ok(Stmt::Call(call));
        }
        let action = self.action()?;
        self.eat(Tok::Semi);
        Ok(Stmt::Action(action))
    }

    /// `apply <policy>[(args)]` in statement position (ADR-0096 amendment,
    /// 2026-11-01). Statement position admitted no `apply` before, so the
    /// form is additive; `apply(p)` stays the condition.
    fn call_stmt(&mut self) -> PResult<CallStmt> {
        let start = self.expect(Tok::ApplyKw, "`apply`")?.span;
        if self.at(Tok::LParen) {
            let span = self.here();
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Parse,
                    span,
                    "`apply(...)` is a condition, not a statement",
                    "a condition goes in an `if`",
                )
                .with_note(
                    "to run a policy here, write `apply NAME` or `apply NAME(args)`; \
                     to test it, write `if apply(NAME) { ... }`",
                ),
            );
            return Err(Fail);
        }
        let policy = self.expect_ident("a policy name")?;
        let mut args = Vec::new();
        let mut end = policy.span;
        if self.eat(Tok::LParen).is_some() {
            while !self.at(Tok::RParen) {
                args.push(self.call_arg()?);
                if self.eat(Tok::Comma).is_none() {
                    break;
                }
            }
            end = self.expect(Tok::RParen, "`)`")?.span;
        }
        Ok(CallStmt {
            policy,
            args,
            span: start.to(end),
        })
    }

    /// `for <var> in <source> { body }` (LAN-303); the caller has
    /// peeked the contextual `for` identifier.
    fn for_stmt(&mut self, depth: u32) -> PResult<ForStmt> {
        self.check_expr_depth(depth)?;
        let start = self.bump().expect("caller peeked `for`").span;
        let var = self.expect_ident("a loop variable name")?;
        self.expect(Tok::InKw, "`in` (`for <var> in <source> { ... }`)")?;
        let source = match self.peek().map(|t| t.kind) {
            Some(Tok::RouteKw | Tok::PeerKw) => ForSource::Field(self.field_path()?),
            Some(Tok::Ident) => ForSource::Set(self.expect_ident("an iteration source")?),
            _ => {
                return Err(self.error_expected(
                    "an iteration source (`route.communities`, `route.as-path`, or an asn-set name)",
                ));
            }
        };
        let span = start.to(source.span());
        self.expect(Tok::LBrace, "`{`")?;
        let mut body = Vec::new();
        while !self.at(Tok::RBrace) {
            if let Ok(stmt) = self.stmt(depth + 1) {
                body.push(stmt);
            } else {
                self.recover_to(&[Tok::Semi, Tok::RBrace], false);
                if self.eat(Tok::Semi).is_none() {
                    break;
                }
            }
        }
        self.expect(Tok::RBrace, "`}`")?;
        Ok(ForStmt {
            var,
            source,
            body,
            span,
        })
    }

    /// `if <cond> { body } [else if <cond> { body }]... [else { body }]`.
    /// The chain parses iteratively into one flat [`IfStmt`]; only a
    /// nested `if` inside a body recurses, at `depth + 1`.
    fn if_stmt(&mut self, depth: u32) -> PResult<IfStmt> {
        let mut branches = vec![self.if_branch(depth)?];
        let mut else_body = None;
        while let Some(else_token) = self.eat(Tok::ElseKw) {
            if self.at(Tok::IfKw) {
                branches.push(self.if_branch(depth)?);
                continue;
            }
            self.expect(Tok::LBrace, "`{` or `if`")?;
            let body = self.if_body(depth)?;
            self.expect(Tok::RBrace, "`}`")?;
            else_body = Some(ElseBody {
                body,
                span: else_token.span,
            });
            break;
        }
        Ok(IfStmt {
            branches,
            else_body,
        })
    }

    /// One `if <cond> { body }` link of a chain.
    fn if_branch(&mut self, depth: u32) -> PResult<IfBranch> {
        let start = self.expect(Tok::IfKw, "`if`")?.span;
        let cond = self.expr(0, &mut 0)?;
        let span = start.to(cond.span());
        self.expect(Tok::LBrace, "`{`")?;
        let body = self.if_body(depth)?;
        self.expect(Tok::RBrace, "`}`")?;
        Ok(IfBranch { cond, body, span })
    }

    /// An `if`/`else` body: actions, `let` bindings and nested `if`
    /// statements. The typechecker caps the nesting; `depth` only
    /// bounds the parse recursion.
    fn if_body(&mut self, depth: u32) -> PResult<Vec<Stmt>> {
        let mut body = Vec::new();
        while !self.at(Tok::RBrace) {
            if self.at(Tok::IfKw) {
                self.check_expr_depth(depth + 1)?;
                body.push(Stmt::If(self.if_stmt(depth + 1)?));
                continue;
            }
            if let Some(token) = self.peek()
                && token.kind == Tok::Ident
                && self.text(token) == "for"
            {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Parse,
                        token.span,
                        "`for` is not allowed in an `if` body",
                        "loops go in term and loop bodies",
                    )
                    .with_note("put the loop in the term body and the `if` inside the loop"),
                );
                return Err(Fail);
            }
            if self.at(Tok::ApplyKw) {
                body.push(Stmt::Call(self.call_stmt()?));
                self.eat(Tok::Semi);
                continue;
            }
            body.push(Stmt::Action(self.action()?));
            self.eat(Tok::Semi);
        }
        Ok(body)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per action keyword; splitting would scatter the statement grammar"
    )]
    fn action(&mut self) -> PResult<ActionStmt> {
        let Some(token) = self.peek() else {
            return Err(self.error_expected("an action"));
        };
        match token.kind {
            Tok::AcceptKw => {
                self.bump();
                Ok(ActionStmt::Accept(token.span))
            }
            Tok::RejectKw => {
                self.bump();
                Ok(ActionStmt::Reject(token.span))
            }
            Tok::SetKw => {
                self.bump();
                let target = self.expect_ident("`local-pref`, `med`, or `next-hop`")?;
                match target.node.as_str() {
                    "local-pref" => {
                        let arg = self.value_expr(0, &mut 0)?;
                        let span = token.span.to(arg.span());
                        Ok(ActionStmt::SetLocalPref(arg, span))
                    }
                    "med" => {
                        let arg = self.value_expr(0, &mut 0)?;
                        let span = token.span.to(arg.span());
                        Ok(ActionStmt::SetMed(arg, span))
                    }
                    "next-hop" => {
                        let arg = if let Some(self_token) = self.eat(Tok::SelfKw) {
                            NextHopArg::Self_(self_token.span)
                        } else if self.at(Tok::Ident) {
                            NextHopArg::Param(self.expect_ident("an `ip` parameter")?)
                        } else {
                            let (addr, span) = self.expect_ip("an IP address or `self`")?;
                            if let Err(why) = NextHopAction::check_specific(addr) {
                                self.push_diag(Diagnostic::coded(
                                    DiagnosticCode::Parse,
                                    span,
                                    format!("invalid `set next-hop {addr}`: {why}"),
                                    "not a usable next hop",
                                ));
                                return Err(Fail);
                            }
                            NextHopArg::Addr(addr, span)
                        };
                        let end = match &arg {
                            NextHopArg::Self_(span) | NextHopArg::Addr(_, span) => *span,
                            NextHopArg::Param(name) => name.span,
                        };
                        Ok(ActionStmt::SetNextHop(arg, token.span.to(end)))
                    }
                    other => {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Parse,
                                target.span,
                                format!("unknown `set` target `{other}`"),
                                "not a settable attribute",
                            )
                            .with_note("settable attributes: local-pref, med, next-hop"),
                        );
                        Err(Fail)
                    }
                }
            }
            Tok::AddKw | Tok::RemoveKw => {
                let add = token.kind == Tok::AddKw;
                self.bump();
                let kind_ident = self.expect_ident(
                    "`community`, `large-community`, `ext-community`, or `any-community`",
                )?;
                let kind = match kind_ident.node.as_str() {
                    "community" => CommunityKind::Standard,
                    "large-community" => CommunityKind::Large,
                    "ext-community" => CommunityKind::Ext,
                    "any-community" => CommunityKind::Any,
                    other => {
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Parse,
                            kind_ident.span,
                            format!("unknown community kind `{other}`"),
                            "expected `community`, `large-community`, `ext-community`, or `any-community`",
                        ));
                        return Err(Fail);
                    }
                };
                // LAN-303: a lowercase identifier here is a binding
                // reference (`remove community <loop-var>`) — well-known
                // names (`NO_EXPORT`, …) keep their literal meaning via
                // the same shape rule `community_lit` applies, so this
                // is purely additive (a non-well-known identifier was a
                // parse error before).
                let arg = match self.peek() {
                    // `in SET` / `not in SET`: `in` never followed an
                    // action's kind keyword before, and a binding named
                    // `not` cannot be followed by `in` (no statement begins
                    // with it), so both forms are additive.
                    Some(word)
                        if word.kind == Tok::InKw
                            || (word.kind == Tok::Ident
                                && self.text(word) == "not"
                                && self.peek_nth(1).map(|t| t.kind) == Some(Tok::InKw)) =>
                    {
                        let negate = word.kind == Tok::Ident;
                        if negate {
                            self.bump();
                        }
                        self.bump();
                        CommunityArg::InSet {
                            set: self.expect_ident("a community-set name")?,
                            negate,
                        }
                    }
                    Some(wildcard) if wildcard.kind == Tok::LargeCommunityWildcard => {
                        CommunityArg::LargeAdminWildcard(self.large_admin_wildcard()?)
                    }
                    Some(wildcard)
                        if matches!(wildcard.kind, Tok::Star | Tok::LargeCommunityAllWildcard) =>
                    {
                        CommunityArg::All(self.all_wildcard(kind)?)
                    }
                    Some(ident)
                        if ident.kind == Tok::Ident && !self.is_well_known_community(ident) =>
                    {
                        self.bump();
                        CommunityArg::Var(Spanned::new(self.text(ident).to_string(), ident.span))
                    }
                    _ => CommunityArg::Lit(self.community_lit()?),
                };
                let end = match &arg {
                    CommunityArg::Lit(lit) => lit.span,
                    CommunityArg::LargeAdminWildcard(global) => global.span,
                    CommunityArg::All(span) => *span,
                    CommunityArg::Var(name) | CommunityArg::InSet { set: name, .. } => name.span,
                };
                let span = token.span.to(end);
                Ok(ActionStmt::Community {
                    add,
                    kind,
                    arg,
                    span,
                })
            }
            Tok::PrependKw => {
                self.bump();
                self.expect(
                    Tok::AsKw,
                    "`as` (`prepend as <asn|self|peer|origin|path-first> <count>`)",
                )?;
                // Computed operands (LAN-296): `self` / `peer` are
                // keyword tokens (previously parse errors here, so
                // purely additive); `origin` is a contextual
                // identifier that flows through the parameter path and
                // is disambiguated against the policy's declared
                // parameters (`PrependAsArg::operand`).
                let asn = if self.eat(Tok::SelfKw).is_some() {
                    PrependAsArg::SelfAs
                } else if self.eat(Tok::PeerKw).is_some() {
                    PrependAsArg::Peer
                } else {
                    PrependAsArg::Value(
                        self.u32_arg("an ASN, `self`, `peer`, `origin`, or `path-first`")?,
                    )
                };
                let count = self.u32_arg("a prepend count")?;
                let span = token.span.to(count.span());
                Ok(ActionStmt::Prepend { asn, count, span })
            }
            // Statement-initial contextual `let` (LAN-302, ADR-0103
            // Decision 2.2): no other statement begins with a bare
            // identifier, so consuming `let` here is purely additive —
            // sets, policies, and parameters named `let` keep working.
            Tok::Ident if self.text(token) == "let" => self.let_stmt(),
            Tok::Ident if self.text(token) == "done" => {
                self.bump();
                Ok(ActionStmt::Done(token.span))
            }
            // Contextual loop control (LAN-303) — same additive rule;
            // the typechecker rejects them outside loop bodies.
            Tok::Ident if self.text(token) == "break" => {
                self.bump();
                Ok(ActionStmt::Break(token.span))
            }
            Tok::Ident if self.text(token) == "continue" => {
                self.bump();
                Ok(ActionStmt::Continue(token.span))
            }
            _ => Err(self.error_expected(
                "an action (`accept`, `done`, `reject`, `set`, `add`, `remove`, `prepend`), `let`, \
                 `break`, or `continue`",
            )),
        }
    }

    /// Whether an identifier token spells a well-known community name
    /// (`NO_EXPORT`, `OV_INVALID`, …) — the same shape + alias rule
    /// `community_lit`'s identifier arm applies, shared so the
    /// binding-vs-literal split in community actions (LAN-303) cannot
    /// disagree with literal parsing.
    fn is_well_known_community(&self, token: Token) -> bool {
        is_well_known_alias(self.text(token))
    }

    /// `let <name> = <value expression>` (LAN-302); the caller has
    /// peeked the contextual `let` identifier.
    fn let_stmt(&mut self) -> PResult<ActionStmt> {
        let start = self.bump().expect("caller peeked `let`").span;
        let name = self.expect_ident("a binding name")?;
        self.expect(Tok::Eq, "`=` (`let <name> = <value expression>`)")?;
        let init = self.value_expr(0, &mut 0)?;
        let span = start.to(init.span());
        Ok(ActionStmt::Let { name, init, span })
    }

    // ── expressions ─────────────────────────────────────────────────

    /// Fail with a spanned diagnostic when `depth` exceeds
    /// [`MAX_EXPR_DEPTH`].
    fn check_expr_depth(&mut self, depth: u32) -> PResult<()> {
        if depth > MAX_EXPR_DEPTH {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Parse,
                    self.here(),
                    format!("expression nesting exceeds {MAX_EXPR_DEPTH} levels"),
                    "too deeply nested",
                )
                .with_note("simplify the condition or split it across terms"),
            );
            return Err(Fail);
        }
        Ok(())
    }

    // Parser recursion bounds groups and right operands, but a left fold
    // can also wrap a tall subtree from a tighter precedence level.
    fn fold_height(&mut self, height: &mut u32, right: u32) -> PResult<()> {
        *height = (*height).max(right) + 1;
        self.check_expr_depth(*height)
    }

    fn expr(&mut self, mut depth: u32, height: &mut u32) -> PResult<Expr> {
        let mut lhs = self.and_expr(depth, height)?;
        while self.eat(Tok::OrOr).is_some() {
            depth += 1;
            let mut right = 0;
            let rhs = self.and_expr(depth, &mut right)?;
            self.fold_height(height, right)?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn and_expr(&mut self, mut depth: u32, height: &mut u32) -> PResult<Expr> {
        let mut lhs = self.unary_expr(depth, height)?;
        while self.eat(Tok::AndAnd).is_some() {
            depth += 1;
            let mut right = 0;
            let rhs = self.unary_expr(depth, &mut right)?;
            self.fold_height(height, right)?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn unary_expr(&mut self, depth: u32, height: &mut u32) -> PResult<Expr> {
        self.check_expr_depth(depth)?;
        *height = 0;
        if let Some(bang) = self.eat(Tok::Bang) {
            let inner = self.unary_expr(depth + 1, height)?;
            self.fold_height(height, 0)?;
            let span = bang.span.to(inner.span());
            return Ok(Expr::Not(Box::new(inner), span));
        }
        if self.eat(Tok::LParen).is_some() {
            let inner = self.expr(depth + 1, height)?;
            self.expect(Tok::RParen, "`)`")?;
            return Ok(inner);
        }
        if self.at(Tok::ApplyKw) {
            return self.apply_expr();
        }
        if self.at(Tok::RouteKw) || self.at(Tok::PeerKw) {
            return self.predicate_expr(height);
        }
        if self.at_exists() {
            return self.exists_expr();
        }
        if self.at(Tok::Ident) {
            return self.ident_condition(depth, height);
        }
        Err(self.error_expected(
            "a condition (`route.<field> ...`, `peer.<field> ...`, `apply(...)`, a value comparison, `!`, or `(`)",
        ))
    }

    /// An identifier-initial condition: a value comparison whose left
    /// side starts with a binding, parameter, or builtin call
    /// (`if penalty >= route.med`, LAN-302), or a dynamic
    /// set-membership probe (`<binding> in <set>`, LAN-303). Both were
    /// parse errors before those slices, so purely additive.
    ///
    /// A separate function on purpose — NOT inlined into
    /// [`unary_expr`](Self::unary_expr): `unary_expr` sits on the
    /// `expr → and_expr → unary_expr` recursion cycle whose frame is
    /// paid once per nesting level, and in debug builds every arm's
    /// temporaries get their own stack slots, so locals here would
    /// enlarge that recurring frame. The `MAX_EXPR_DEPTH` guard bounds
    /// the *depth*; keeping the cycle's frames lean is what keeps
    /// depth × frame inside the smallest stacks compilation runs on
    /// (pinned by the 1 MiB small-stack regression tests).
    #[inline(never)]
    fn ident_condition(&mut self, depth: u32, height: &mut u32) -> PResult<Expr> {
        let name = self.expect_ident("a condition")?;
        if self.eat(Tok::InKw).is_some() {
            let set = self.expect_ident("a set name")?;
            return Ok(Expr::IdentIn { ident: name, set });
        }
        let atom = if self.at(Tok::LParen) {
            self.value_call(name, depth, height)?
        } else {
            ValueExprAst::Ident(name)
        };
        let lhs = self.value_expr_from_atom(atom, height)?;
        self.value_cmp_tail(lhs, height)
    }

    fn apply_expr(&mut self) -> PResult<Expr> {
        let start = self.expect(Tok::ApplyKw, "`apply`")?.span;
        self.expect(Tok::LParen, "`(`")?;
        let policy = self.expect_ident("a policy name")?;
        let mut args = Vec::new();
        if self.eat(Tok::LParen).is_some() {
            while !self.at(Tok::RParen) {
                args.push(self.call_arg()?);
                if self.eat(Tok::Comma).is_none() {
                    break;
                }
            }
            self.expect(Tok::RParen, "`)`")?;
        }
        let end = self.expect(Tok::RParen, "`)`")?.span;
        Ok(Expr::Apply {
            policy,
            args,
            span: start.to(end),
        })
    }

    // ── value expressions (LAN-299) ─────────────────────────────────

    /// The arithmetic operator at the cursor, if any.
    fn peek_arith(&self) -> Option<ArithOp> {
        match self.peek().map(|t| t.kind) {
            Some(Tok::Plus) => Some(ArithOp::Add),
            Some(Tok::Minus) => Some(ArithOp::Sub),
            Some(Tok::Star) => Some(ArithOp::Mul),
            Some(Tok::Slash) => Some(ArithOp::Div),
            Some(Tok::Percent) => Some(ArithOp::Rem),
            _ => None,
        }
    }

    /// `value_expr := value_mul (("+"|"-") value_mul)*` — saturating
    /// u32 arithmetic (LAN-299, LAN-2791). `*`/`/`/`%` bind tighter than `+`/`-`;
    /// both bind tighter than comparisons. Chained operators count
    /// toward [`MAX_EXPR_DEPTH`] like `&&`/`||` chains do.
    fn value_expr(&mut self, mut depth: u32, height: &mut u32) -> PResult<ValueExprAst> {
        let mut lhs = self.value_mul(depth, height)?;
        while let Some(op @ (ArithOp::Add | ArithOp::Sub)) = self.peek_arith() {
            self.bump();
            depth += 1;
            self.check_expr_depth(depth)?;
            let mut right = 0;
            let rhs = self.value_mul(depth, &mut right)?;
            self.fold_height(height, right)?;
            let span = lhs.span().to(rhs.span());
            lhs = ValueExprAst::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    /// `value_mul := value_atom (("*"|"/"|"%") value_atom)*`.
    fn value_mul(&mut self, mut depth: u32, height: &mut u32) -> PResult<ValueExprAst> {
        let mut lhs = self.value_atom(depth, height)?;
        while let Some(op @ (ArithOp::Mul | ArithOp::Div | ArithOp::Rem)) = self.peek_arith() {
            self.bump();
            depth += 1;
            self.check_expr_depth(depth)?;
            let mut right = 0;
            let rhs = self.value_atom(depth, &mut right)?;
            self.fold_height(height, right)?;
            let span = lhs.span().to(rhs.span());
            lhs = ValueExprAst::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    /// One value operand: integer literal, parameter or builtin call
    /// (`min`/`max`/`clamp` — contextual: only an identifier followed
    /// by `(` is a call), `route.`/`peer.` field, or a parenthesized
    /// value expression.
    fn value_atom(&mut self, depth: u32, height: &mut u32) -> PResult<ValueExprAst> {
        self.check_expr_depth(depth)?;
        *height = 0;
        match self.peek().map(|t| t.kind) {
            Some(Tok::Int) => {
                let (value, span) = self.expect_u32("a u32 value")?;
                Ok(ValueExprAst::Lit(value, span))
            }
            // LAN-303: a standard community literal is a community value,
            // so `c == 65000:100` compares a communities-loop binding
            // against one community; LAN-2794 keeps it typed, so it never
            // meets an ASN or arithmetic. Large/extended literals stay
            // rejected here.
            Some(Tok::StdCommunityLit) => {
                let lit = self.community_lit()?;
                let CommunityLit::Standard(value) = lit.node else {
                    unreachable!("StdCommunityLit tokens parse as Standard")
                };
                Ok(ValueExprAst::Community(value, lit.span))
            }
            Some(Tok::Ident) => {
                let name = self.expect_ident("a parameter or builtin")?;
                if self.at(Tok::LParen) {
                    self.value_call(name, depth, height)
                } else {
                    Ok(ValueExprAst::Ident(name))
                }
            }
            Some(Tok::RouteKw | Tok::PeerKw) => Ok(ValueExprAst::Field(self.field_path()?)),
            Some(Tok::LParen) => {
                self.bump();
                let inner = self.value_expr(depth + 1, height)?;
                self.expect(Tok::RParen, "`)`")?;
                Ok(inner)
            }
            _ => Err(self.error_expected(
                "a u32 value (integer, parameter, `route.<field>`, `min(`/`max(`/`clamp(`, or `(`)",
            )),
        }
    }

    /// The argument list of a builtin call; the typechecker validates
    /// the name and arity.
    fn value_call(
        &mut self,
        name: Spanned<String>,
        depth: u32,
        height: &mut u32,
    ) -> PResult<ValueExprAst> {
        self.expect(Tok::LParen, "`(`")?;
        let mut args = Vec::new();
        while !self.at(Tok::RParen) {
            let mut arg_height = 0;
            args.push(self.value_expr(depth + 1, &mut arg_height)?);
            *height = (*height).max(arg_height + 1);
            self.check_expr_depth(*height)?;
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        let end = self
            .expect(Tok::RParen, "`)` or `,` and another argument")?
            .span;
        let span = name.span.to(end);
        Ok(ValueExprAst::Call { name, args, span })
    }

    /// Continue a value expression whose first atom is already parsed
    /// (the comparison-RHS path: `rhs()` consumed an atom, then an
    /// arithmetic operator appeared). Finishes the `*`-level run the
    /// atom opens, then the `+`-level.
    fn value_expr_from_atom(
        &mut self,
        atom: ValueExprAst,
        height: &mut u32,
    ) -> PResult<ValueExprAst> {
        let mut lhs = atom;
        let mut depth = 0u32;
        while let Some(op @ (ArithOp::Mul | ArithOp::Div | ArithOp::Rem)) = self.peek_arith() {
            self.bump();
            depth += 1;
            self.check_expr_depth(depth)?;
            let mut right = 0;
            let rhs = self.value_atom(depth, &mut right)?;
            self.fold_height(height, right)?;
            let span = lhs.span().to(rhs.span());
            lhs = ValueExprAst::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        while let Some(op @ (ArithOp::Add | ArithOp::Sub)) = self.peek_arith() {
            self.bump();
            depth += 1;
            self.check_expr_depth(depth)?;
            let mut right = 0;
            let rhs = self.value_mul(depth, &mut right)?;
            self.fold_height(height, right)?;
            let span = lhs.span().to(rhs.span());
            lhs = ValueExprAst::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    /// Reinterpret an already-parsed comparison RHS as a value-expr
    /// atom (the arithmetic-continuation path). Non-u32-shaped
    /// operands get a spanned diagnostic.
    fn rhs_into_value_atom(&mut self, rhs: Rhs, height: &mut u32) -> PResult<ValueExprAst> {
        match rhs {
            Rhs::Int(value, span) => Ok(ValueExprAst::Lit(value, span)),
            Rhs::Ident(name) => {
                if self.at(Tok::LParen) {
                    self.value_call(name, 0, height)
                } else {
                    Ok(ValueExprAst::Ident(name))
                }
            }
            Rhs::Field(path) => Ok(ValueExprAst::Field(path)),
            other => {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Parse,
                    other.span(),
                    format!(
                        "arithmetic requires u32 operands, found {}",
                        other.describe()
                    ),
                    "not a u32 operand",
                ));
                Err(Fail)
            }
        }
    }

    fn field_path(&mut self) -> PResult<FieldPath> {
        let root_token = self.bump().expect("caller checked route/peer");
        let root = if root_token.kind == Tok::RouteKw {
            FieldRoot::Route
        } else {
            FieldRoot::Peer
        };
        let mut segs = Vec::new();
        let mut span = root_token.span;
        while self.eat(Tok::Dot).is_some() {
            let seg = self.expect_ident("a field name")?;
            span = span.to(seg.span);
            segs.push(seg);
        }
        if segs.is_empty() {
            return Err(self.error_expected("`.` and a field name"));
        }
        Ok(FieldPath { root, segs, span })
    }

    /// `exists` followed by a field (LAN-2790). A contextual keyword: an
    /// identifier followed by `route`/`peer` was a parse error before,
    /// so a binding or parameter named `exists` keeps working.
    fn at_exists(&self) -> bool {
        self.peek()
            .is_some_and(|t| t.kind == Tok::Ident && self.text(t) == "exists")
            && self
                .peek_nth(1)
                .is_some_and(|t| matches!(t.kind, Tok::RouteKw | Tok::PeerKw))
    }

    /// `exists route.<field>` / `exists peer.<field>`. Kept out of
    /// [`unary_expr`](Self::unary_expr) for the same stack-frame reason
    /// as [`ident_condition`](Self::ident_condition).
    #[inline(never)]
    fn exists_expr(&mut self) -> PResult<Expr> {
        let keyword = self.expect_ident("`exists`")?;
        let field = self.field_path()?;
        let span = keyword.span.to(field.span);
        Ok(Expr::Exists { field, span })
    }

    fn predicate_expr(&mut self, height: &mut u32) -> PResult<Expr> {
        let field = self.field_path()?;
        // LAN-299: arithmetic after the field makes the whole
        // comparison a value comparison (`route.med + 50 >= p`).
        if self.peek_arith().is_some() {
            let lhs = self.value_expr_from_atom(ValueExprAst::Field(field), height)?;
            return self.value_cmp_tail(lhs, height);
        }
        let Some(op_token) = self.peek() else {
            return Err(self.error_expected(
                "an operator (`==`, `!=`, `>=`, `<=`, `in`, `has`, `matches`, or `contains`)",
            ));
        };
        match op_token.kind {
            Tok::EqEq | Tok::NotEq | Tok::GtEq | Tok::LtEq => {
                self.bump();
                let op = match op_token.kind {
                    Tok::EqEq => CmpOp::Eq,
                    Tok::NotEq => CmpOp::Ne,
                    Tok::GtEq => CmpOp::Ge,
                    _ => CmpOp::Le,
                };
                // LAN-299: `(` after a comparison operator can only
                // open a value expression (it was a parse error before
                // arithmetic landed), e.g. `route.med == (x + 2) * 3`.
                if self.at(Tok::LParen) {
                    let rhs = self.value_expr(0, height)?;
                    let span = field.span.to(rhs.span());
                    return Ok(Expr::ValueCmp {
                        lhs: ValueExprAst::Field(field),
                        op,
                        rhs,
                        span,
                    });
                }
                let rhs = self.rhs()?;
                // LAN-299: an arithmetic operator (or a builtin call's
                // `(`) after the RHS atom upgrades the comparison to a
                // value comparison; plain shapes keep the legacy
                // (never-match-on-absent) `Cmp` form.
                if self.peek_arith().is_some()
                    || (matches!(rhs, Rhs::Ident(_)) && self.at(Tok::LParen))
                {
                    let atom = self.rhs_into_value_atom(rhs, height)?;
                    let rhs = self.value_expr_from_atom(atom, height)?;
                    let span = field.span.to(rhs.span());
                    return Ok(Expr::ValueCmp {
                        lhs: ValueExprAst::Field(field),
                        op,
                        rhs,
                        span,
                    });
                }
                let span = field.span.to(rhs.span());
                Ok(Expr::Cmp {
                    field,
                    op,
                    rhs,
                    span,
                })
            }
            Tok::InKw => {
                self.bump();
                let set = self.expect_ident("a set name")?;
                Ok(Expr::In { field, set })
            }
            Tok::HasKw => {
                self.bump();
                // A well-known name (`NO_EXPORT`) stays a literal; any other
                // identifier, `TAG` included, names a `community` parameter.
                if let Some(token) = self.peek()
                    && token.kind == Tok::Ident
                    && !self.is_well_known_community(token)
                {
                    let param = self.expect_ident("a community parameter")?;
                    return Ok(Expr::HasParam { field, param });
                }
                let lit = self.community_lit()?;
                Ok(Expr::Has { field, lit })
            }
            Tok::MatchesKw => {
                self.bump();
                let pattern = self.expect_str("a regex string")?;
                Ok(Expr::Matches { field, pattern })
            }
            Tok::ContainsKw => {
                self.bump();
                let asn = self.u32_arg("an ASN")?;
                Ok(Expr::Contains { field, asn })
            }
            _ => Err(self.error_expected(
                "an operator (`==`, `!=`, `>=`, `<=`, `in`, `has`, `matches`, or `contains`)",
            )),
        }
    }

    /// The `<cmp-op> <value-expr>` tail of a value comparison whose
    /// left side is already parsed (LAN-299).
    fn value_cmp_tail(&mut self, lhs: ValueExprAst, height: &mut u32) -> PResult<Expr> {
        let op = match self.peek().map(|t| t.kind) {
            Some(Tok::EqEq) => CmpOp::Eq,
            Some(Tok::NotEq) => CmpOp::Ne,
            Some(Tok::GtEq) => CmpOp::Ge,
            Some(Tok::LtEq) => CmpOp::Le,
            _ => {
                return Err(
                    self.error_expected("a comparison operator (`==`, `!=`, `>=`, or `<=`)")
                );
            }
        };
        self.bump();
        // A comparison is a predicate, not another arithmetic level.
        // Boolean operators wrap the taller operand, not their sum.
        let mut right = 0;
        let rhs = self.value_expr(0, &mut right)?;
        *height = (*height).max(right);
        let span = lhs.span().to(rhs.span());
        Ok(Expr::ValueCmp { lhs, op, rhs, span })
    }

    fn rhs(&mut self) -> PResult<Rhs> {
        let Some(token) = self.peek() else {
            return Err(self.error_expected("a comparison operand"));
        };
        match token.kind {
            Tok::Int => {
                let (value, span) = self.expect_u32("an integer")?;
                Ok(Rhs::Int(value, span))
            }
            Tok::Ident => Ok(Rhs::Ident(self.expect_ident("an operand")?)),
            Tok::Ipv4Lit | Tok::Ipv6Lit => {
                let (addr, span) = self.expect_ip("an IP address")?;
                Ok(Rhs::Ip(addr, span))
            }
            Tok::PrefixLit => {
                let (prefix, span) = self.expect_prefix()?;
                Ok(Rhs::Prefix(prefix, span))
            }
            Tok::Str => Ok(Rhs::Str(self.expect_str("a string")?)),
            Tok::StdCommunityLit | Tok::LargeCommunityLit | Tok::ExtCommunityLit => {
                Ok(Rhs::Community(self.community_lit()?))
            }
            // Field-vs-field comparison (`route.next-hop ==
            // peer.address`); the typechecker restricts which pairs
            // are legal.
            Tok::RouteKw | Tok::PeerKw => Ok(Rhs::Field(self.field_path()?)),
            _ => Err(self.error_expected(
                "a comparison operand (integer, identifier, IP, prefix, or string)",
            )),
        }
    }

    // ── tests ───────────────────────────────────────────────────────

    fn test_def(&mut self) -> PResult<TestDef> {
        self.expect(Tok::TestKw, "`test`")?;
        let name = self.expect_ident("a test name")?;
        self.expect(Tok::LBrace, "`{`")?;

        // LAN-305: `dataset NAME { ... }` content overrides come
        // before the route fixture (contextual identifier — a route
        // fixture never starts with a bare ident here).
        let mut datasets = Vec::new();
        while self
            .peek()
            .is_some_and(|t| t.kind == Tok::Ident && self.text(t) == "dataset")
        {
            datasets.push(self.test_dataset_def()?);
        }

        self.expect(Tok::RouteKw, "a `route { ... }` fixture")?;
        self.expect(Tok::LBrace, "`{`")?;
        let mut route = Vec::new();
        while !self.at(Tok::RBrace) {
            route.push(self.route_field()?);
            self.eat(Tok::Semi);
        }
        self.expect(Tok::RBrace, "`}`")?;

        let mut peer = Vec::new();
        if self.eat(Tok::PeerKw).is_some() {
            self.expect(Tok::LBrace, "`{`")?;
            while !self.at(Tok::RBrace) {
                peer.push(self.peer_field()?);
                self.eat(Tok::Semi);
            }
            self.expect(Tok::RBrace, "`}`")?;
        }

        let mut expects = Vec::new();
        while self.at(Tok::ExpectKw) {
            expects.push(self.expect_def()?);
        }
        if expects.is_empty() {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                self.here(),
                "test has no `expect`",
                "expected at least one `expect <policy> == accept|reject|error`",
            ));
            return Err(Fail);
        }
        self.expect(Tok::RBrace, "`}`")?;
        Ok(TestDef {
            name,
            datasets,
            route,
            peer,
            expects,
        })
    }

    fn route_field(&mut self) -> PResult<RouteField> {
        let field = self.expect_ident(
            "a route fixture field (`prefix`, `communities`, `as-path`, `rpki`, ...)",
        )?;
        match field.node.as_str() {
            "prefix" => {
                let (prefix, span) = self.expect_prefix()?;
                Ok(RouteField::Prefix(prefix, field.span.to(span)))
            }
            "communities" => {
                let (lits, span) = self.community_list()?;
                Ok(RouteField::Communities(lits, field.span.to(span)))
            }
            "large-communities" => {
                let (lits, span) = self.community_list()?;
                Ok(RouteField::LargeCommunities(lits, field.span.to(span)))
            }
            "ext-communities" => {
                let (lits, span) = self.community_list()?;
                Ok(RouteField::ExtCommunities(lits, field.span.to(span)))
            }
            "as-path" => Ok(RouteField::AsPath(
                self.expect_str("a space-separated ASN string (e.g. \"65001 65002\")")?,
            )),
            "next-hop" => {
                let (addr, span) = self.expect_ip("an IP address")?;
                Ok(RouteField::NextHop(addr, field.span.to(span)))
            }
            "local-pref" => {
                let (value, span) = self.expect_u32("a u32 value")?;
                Ok(RouteField::LocalPref(value, field.span.to(span)))
            }
            "med" => {
                let (value, span) = self.expect_u32("a u32 value")?;
                Ok(RouteField::Med(value, field.span.to(span)))
            }
            "rpki" => Ok(RouteField::Rpki(
                self.expect_ident("`valid`, `invalid`, or `not-found`")?,
            )),
            "aspa" => Ok(RouteField::Aspa(
                self.expect_ident("`valid`, `invalid`, or `unknown`")?,
            )),
            "route-type" => Ok(RouteField::RouteType(
                self.expect_ident("`local`, `internal`, or `external`")?,
            )),
            "evpn-route-type" => {
                let (value, span) = self.expect_u32("an EVPN route type (0-255)")?;
                Ok(RouteField::EvpnRouteType(value, field.span.to(span)))
            }
            "family" => Ok(RouteField::Family(
                self.expect_ident("a route family (`ipv4-unicast`, `evpn`, ...)")?,
            )),
            other => {
                let known = [
                    "prefix",
                    "communities",
                    "large-communities",
                    "ext-communities",
                    "as-path",
                    "next-hop",
                    "local-pref",
                    "med",
                    "rpki",
                    "aspa",
                    "route-type",
                    "evpn-route-type",
                    "family",
                ];
                let mut diag = Diagnostic::coded(
                    DiagnosticCode::Parse,
                    field.span,
                    format!("unknown route fixture field `{other}`"),
                    "not a route fixture field",
                );
                if let Some(suggestion) = super::diag::closest(other, known) {
                    diag = diag.with_note(format!("did you mean `{suggestion}`?"));
                }
                self.push_diag(diag);
                Err(Fail)
            }
        }
    }

    fn community_list(&mut self) -> PResult<(Vec<Spanned<CommunityLit>>, Span)> {
        let start = self.expect(Tok::LBracket, "`[`")?.span;
        let mut lits = Vec::new();
        while !self.at(Tok::RBracket) {
            lits.push(self.community_lit()?);
            if self.eat(Tok::Comma).is_none() {
                break;
            }
        }
        let end = self.expect(Tok::RBracket, "`]`")?.span;
        Ok((lits, start.to(end)))
    }

    fn peer_field(&mut self) -> PResult<PeerField> {
        let field =
            self.expect_ident("a peer fixture field (`address`, `asn`, `local-as`, `group`)")?;
        match field.node.as_str() {
            "address" => {
                let (addr, _) = self.expect_ip("an IP address")?;
                Ok(PeerField::Address(addr))
            }
            "asn" => {
                let (value, _) = self.expect_u32("an ASN")?;
                Ok(PeerField::Asn(value))
            }
            "local-as" => {
                let (value, _) = self.expect_u32("an ASN")?;
                Ok(PeerField::LocalAs(value))
            }
            "group" => Ok(PeerField::Group(self.expect_str("a group name string")?)),
            other => {
                let mut diag = Diagnostic::coded(
                    DiagnosticCode::Parse,
                    field.span,
                    format!("unknown peer fixture field `{other}`"),
                    "not a peer fixture field",
                );
                if let Some(suggestion) =
                    super::diag::closest(other, ["address", "asn", "local-as", "group"])
                {
                    diag = diag.with_note(format!("did you mean `{suggestion}`?"));
                }
                self.push_diag(diag);
                Err(Fail)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the linear expectation grammar keeps recovery and stage-tagged diagnostics at each syntax boundary"
    )]
    fn expect_def(&mut self) -> PResult<ExpectDef> {
        self.expect(Tok::ExpectKw, "`expect`")?;
        // `chain` is contextual: only `chain [` starts a chain, so a
        // policy named `chain` keeps working.
        let chain = self
            .peek()
            .is_some_and(|t| t.kind == Tok::Ident && self.text(t) == "chain")
            && self.peek_nth(1).is_some_and(|t| t.kind == Tok::LBracket);
        let mut calls = Vec::new();
        if chain {
            self.bump();
            let open = self.expect(Tok::LBracket, "`[`")?.span;
            while !self.at(Tok::RBracket) {
                calls.push(self.expect_call()?);
                if self.eat(Tok::Comma).is_none() {
                    break;
                }
            }
            let close = self
                .expect(Tok::RBracket, "`]` or `,` and another policy")?
                .span;
            if calls.is_empty() {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Parse,
                    open.to(close),
                    "empty chain",
                    "a chain names at least one policy",
                ));
                return Err(Fail);
            }
        } else {
            calls.push(self.expect_call()?);
        }
        self.expect(Tok::EqEq, "`==`")?;
        let verdict = match self.peek().map(|t| t.kind) {
            Some(Tok::AcceptKw) => {
                self.bump();
                ExpectVerdict::Accept
            }
            Some(Tok::RejectKw) => {
                self.bump();
                ExpectVerdict::Reject
            }
            // `error` is contextual (LAN-301): this position held only
            // `accept`/`reject` before, so no reserved word is added.
            // An optional kind identifier pins the EvalErrorKind label
            // (kebab-case munch keeps `divide-by-zero` one token).
            Some(Tok::Ident) if self.peek().is_some_and(|t| self.text(t) == "error") => {
                self.bump();
                let kind = if self.at(Tok::Ident) {
                    let kind = self.expect_ident("an evaluation-error kind")?;
                    if matches!(
                        kind.node.as_str(),
                        "overflow" | "underflow" | "clamp-inverted"
                    ) {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Parse,
                                kind.span,
                                format!("`{}` is a retired evaluation-error kind", kind.node),
                                "retired error kind",
                            )
                            .with_note(
                                "arithmetic now saturates and clamp uses min(max(value, lo), hi); \
                                 expect the resulting verdict and modifications instead",
                            ),
                        );
                        return Err(Fail);
                    }
                    if !crate::eval::EvalErrorKind::LABELS.contains(&kind.node.as_str()) {
                        let mut diag = Diagnostic::coded(
                            DiagnosticCode::Parse,
                            kind.span,
                            format!("`{}` is not an evaluation-error kind", kind.node),
                            "unknown error kind",
                        );
                        if let Some(suggestion) = super::diag::closest(
                            &kind.node,
                            crate::eval::EvalErrorKind::LABELS.iter().copied(),
                        ) {
                            diag = diag.with_note(format!("did you mean `{suggestion}`?"));
                        }
                        self.push_diag(diag);
                        return Err(Fail);
                    }
                    Some(kind)
                } else {
                    None
                };
                ExpectVerdict::Error(kind)
            }
            _ => return Err(self.error_expected("`accept`, `reject`, or `error`")),
        };
        let mut with = Vec::new();
        let mut with_only = false;
        if let Some(with_kw) = self.eat(Tok::WithKw) {
            if matches!(verdict, ExpectVerdict::Error(_)) {
                // An erroring evaluation discards every staged
                // modification (ADR-0103 Decision 4), so there is
                // nothing for a `with` assertion to check.
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Parse,
                    with_kw.span,
                    "`with` assertions cannot follow `== error`".to_string(),
                    "an evaluation error discards all modifications",
                ));
                return Err(Fail);
            }
            if self
                .peek()
                .is_some_and(|t| t.kind == Tok::Ident && self.text(t) == "only")
            {
                self.bump();
                with_only = true;
            }
            loop {
                with.push(self.with_assertion()?);
                if self.eat(Tok::Comma).is_none() {
                    break;
                }
            }
        }
        Ok(ExpectDef {
            chain,
            calls,
            verdict,
            with,
            with_only,
        })
    }

    fn expect_call(&mut self) -> PResult<ExpectCall> {
        let policy = self.expect_ident("a policy name")?;
        let mut args = Vec::new();
        if self.eat(Tok::LParen).is_some() {
            while !self.at(Tok::RParen) {
                args.push(self.call_arg()?);
                if self.eat(Tok::Comma).is_none() {
                    break;
                }
            }
            self.expect(Tok::RParen, "`)`")?;
        }
        Ok(ExpectCall { policy, args })
    }

    /// The community literal after a `removes`/`without` community
    /// keyword (`community`, `large-community`, `ext-community`).
    fn with_community_keyword(&mut self) -> bool {
        self.peek().is_some_and(|t| {
            t.kind == Tok::Ident
                && matches!(
                    self.text(t),
                    "community" | "large-community" | "ext-community"
                )
        })
    }

    fn with_assertion(&mut self) -> PResult<WithAssertion> {
        if self
            .peek()
            .is_some_and(|t| t.kind == Tok::Ident && self.text(t) == "not")
        {
            return self.not_removed_assertion();
        }
        // `removes` / `without` are contextual: this position held only
        // attribute names before, so no reserved word is added.
        let modifier = self
            .peek()
            .filter(|t| t.kind == Tok::Ident && matches!(self.text(*t), "removes" | "without"))
            .map(|t| self.text(t).to_string());
        if let Some(modifier) = modifier {
            self.bump();
            if self.with_community_keyword() {
                let kind = self.bump().expect("peeked community kind");
                if modifier == "removes"
                    && let Some(wildcard) = self.removes_wildcard(kind)?
                {
                    return Ok(wildcard);
                }
                let lit = self.community_lit()?;
                return Ok(if modifier == "removes" {
                    WithAssertion::Removes(lit)
                } else {
                    WithAssertion::WithoutCommunity(lit)
                });
            }
            if modifier == "removes" {
                return Err(self.error_expected(
                    "`community`, `large-community`, or `ext-community` after `removes`",
                ));
            }
            if self.eat(Tok::PrependKw).is_some() {
                return Ok(WithAssertion::Without(ScalarAttr::Prepend));
            }
            let attr =
                self.peek()
                    .filter(|t| t.kind == Tok::Ident)
                    .and_then(|t| match self.text(t) {
                        "local-pref" => Some(ScalarAttr::LocalPref),
                        "med" => Some(ScalarAttr::Med),
                        "next-hop" => Some(ScalarAttr::NextHop),
                        _ => None,
                    });
            return match attr {
                Some(attr) => {
                    self.bump();
                    Ok(WithAssertion::Without(attr))
                }
                None => Err(self.error_expected(
                    "`local-pref`, `med`, `next-hop`, `prepend`, or a community after `without`",
                )),
            };
        }
        if self.eat(Tok::PrependKw).is_some() {
            if self.peek().is_some_and(|t| t.kind == Tok::Str) {
                return self.prepend_path_assertion();
            }
            return self.prepend_count_assertion();
        }
        let field =
            self.expect_ident("an assertion (`local-pref`, `med`, `next-hop`, `community`, ...)")?;
        match field.node.as_str() {
            "local-pref" => {
                let (value, _) = self.expect_u32("a u32 value")?;
                Ok(WithAssertion::LocalPref(value))
            }
            "med" => {
                let (value, _) = self.expect_u32("a u32 value")?;
                Ok(WithAssertion::Med(value))
            }
            "next-hop" => {
                if let Some(self_token) = self.eat(Tok::SelfKw) {
                    Ok(WithAssertion::NextHop(NextHopArg::Self_(self_token.span)))
                } else {
                    let (addr, span) = self.expect_ip("an IP address or `self`")?;
                    Ok(WithAssertion::NextHop(NextHopArg::Addr(addr, span)))
                }
            }
            "community" | "large-community" | "ext-community" => {
                Ok(WithAssertion::Community(self.community_lit()?))
            }
            other => {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Parse,
                        field.span,
                        format!("unknown `with` assertion `{other}`"),
                        "not an assertable attribute",
                    )
                    .with_note(
                        "assertable: local-pref, med, next-hop, community, large-community, ext-community, prepend, removes COMMUNITY, without ATTRIBUTE",
                    ),
                );
                Err(Fail)
            }
        }
    }

    fn not_removed_assertion(&mut self) -> PResult<WithAssertion> {
        self.bump();
        let removed = self.expect_ident("`removed` after `not`")?;
        if removed.node != "removed" {
            return Err(self.error_expected("`removed` after `not`"));
        }
        if !self.with_community_keyword() {
            return Err(self.error_expected("a community kind after `not removed`"));
        }
        self.bump();
        Ok(WithAssertion::NotRemoved(self.community_lit()?))
    }

    /// A wildcard `removes` operand after the community keyword `kind`:
    /// `GA:*:*` for large communities, or the strip-all form of any kind.
    fn removes_wildcard(&mut self, kind: Token) -> PResult<Option<WithAssertion>> {
        let kind = match self.text(kind) {
            "large-community" => CommunityKind::Large,
            "ext-community" => CommunityKind::Ext,
            _ => CommunityKind::Standard,
        };
        if kind == CommunityKind::Large && self.at(Tok::LargeCommunityWildcard) {
            return Ok(Some(WithAssertion::RemovesLargeAdmin(
                self.large_admin_wildcard()?.node,
            )));
        }
        if self.at(Tok::Star) || self.at(Tok::LargeCommunityAllWildcard) {
            self.all_wildcard(kind)?;
            return Ok(Some(WithAssertion::RemovesAll(kind)));
        }
        Ok(None)
    }

    /// The strip-all operand: `*` for standard and extended communities,
    /// `*:*:*` for large communities (the literal shape of each kind).
    fn all_wildcard(&mut self, kind: CommunityKind) -> PResult<Span> {
        let (expected, wrong, hint) = match kind {
            CommunityKind::Large => (
                Tok::LargeCommunityAllWildcard,
                Tok::Star,
                "write every large community as `*:*:*`",
            ),
            CommunityKind::Standard | CommunityKind::Ext | CommunityKind::Any => (
                Tok::Star,
                Tok::LargeCommunityAllWildcard,
                "`*:*:*` is the large-community form; write `*`",
            ),
        };
        if let Some(token) = self.peek().filter(|token| token.kind == wrong) {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Parse,
                token.span,
                format!("wrong wildcard for `{}`", super::typeck::kind_keyword(kind)),
                hint,
            ));
            return Err(Fail);
        }
        Ok(self.expect(expected, "a community wildcard")?.span)
    }

    fn large_admin_wildcard(&mut self) -> PResult<Spanned<u32>> {
        let wildcard = self.expect(Tok::LargeCommunityWildcard, "`GA:*:*`")?;
        let global = self
            .text(wildcard)
            .split(':')
            .next()
            .expect("token shape")
            .to_owned();
        Ok(Spanned::new(
            self.parse_u32_text(&global, wildcard.span)?,
            wildcard.span,
        ))
    }
}

/// Address-family length ceiling for a prefix's `ge`/`le` bounds.
fn address_bits(prefix: Prefix) -> u8 {
    match prefix {
        Prefix::V4(_) => 32,
        Prefix::V6(_) => 128,
    }
}

// ---------------------------------------------------------------------
// Dataset file parsing (LAN-305)
// ---------------------------------------------------------------------

/// Whether `text` is a well-known community name (`NO_EXPORT`,
/// `OV_INVALID`, …): the exact alias list the literal parser accepts,
/// not any all-caps identifier. Name reservation also covers future
/// RFC-assigned aliases without making them literals here.
pub(super) fn is_well_known_alias(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_uppercase() || c == '_') && parse_community_match(text).is_ok()
}

/// One call-form argument from its text, through the language's own
/// lexer and argument grammar: configured chain references and the
/// policy dry-run RPCs accept exactly what an `expect` or `apply` does.
///
/// # Errors
///
/// The lexer or parser diagnostic for a malformed argument.
pub(crate) fn parse_call_arg_text(text: &str) -> Result<CallArg, String> {
    let (tokens, lex_diags) = lex(text, 0);
    if let Some(diag) = lex_diags.first() {
        return Err(diag.message.clone());
    }
    let mut parser = Parser {
        src: text,
        tokens,
        pos: 0,
        file: 0,
        diags: Vec::new(),
    };
    let Ok(arg) = parser.call_arg() else {
        return Err(parser.diags.first().map_or_else(
            || format!("invalid argument {text:?}"),
            |diag| diag.message.clone(),
        ));
    };
    if parser.peek().is_some() {
        return Err(format!(
            "argument {text:?} is not a single integer, standard community, IP address or set name"
        ));
    }
    Ok(arg.node)
}

/// Parse dataset file text as `kind` — the operator-facing file
/// format: one entry per line, `#` comments (the rpol lexer's own
/// comment syntax), whitespace-tolerant. Entries go through the same
/// literal parsers `.rpol` set definitions use ([`Parser::prefix_entry`],
/// `expect_u32`, [`Parser::community_lit`]), so a value that is valid
/// in source is valid in a file and vice versa. Enforces
/// [`MAX_DATASET_RECORDS`]; byte bounds are the file loader's job.
///
/// # Errors
///
/// The first parse failure, prefixed with its 1-based line number.
pub(crate) fn parse_dataset_text(text: &str, kind: DatasetKind) -> Result<DatasetData, String> {
    let mut prefixes: Vec<PrefixSetEntry> = Vec::new();
    let mut asns: Vec<AsnMember> = Vec::new();
    // Exact members and patterns go straight to their own lists, so a
    // million-record exact file peaks as it did before patterns.
    let mut communities: Vec<CommunityMatch> = Vec::new();
    let mut patterns: Vec<CommunityPattern> = Vec::new();
    let mut records = 0usize;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let (tokens, lex_diags) = lex(line, 0);
        if let Some(diag) = lex_diags.first() {
            return Err(format!("line {number}: {}", diag.message));
        }
        if tokens.is_empty() {
            // Blank or comment-only line.
            continue;
        }
        records += 1;
        if records > MAX_DATASET_RECORDS {
            return Err(format!(
                "line {number}: more than {MAX_DATASET_RECORDS} records"
            ));
        }
        let mut parser = Parser {
            src: line,
            tokens,
            pos: 0,
            file: 0,
            diags: Vec::new(),
        };
        let result = match kind {
            DatasetKind::Prefix => parser.prefix_entry().map(|entry| {
                prefixes.push(PrefixSetEntry {
                    prefix: entry.prefix,
                    ge: entry.ge,
                    le: entry.le,
                });
            }),
            DatasetKind::Asn => parser.asn_member().map(|member| asns.push(member.node)),
            DatasetKind::Community => parser.community_member().map(|member| match member.node {
                CommunityMember::Exact(cm) => communities.push(cm),
                CommunityMember::Pattern(pattern) => patterns.push(*pattern),
            }),
        };
        if result.is_err() {
            let message = parser
                .diags
                .first()
                .map_or_else(|| "invalid entry".to_string(), |diag| diag.message.clone());
            return Err(format!("line {number}: {message}"));
        }
        if let Some(extra) = parser.peek() {
            return Err(format!(
                "line {number}: unexpected {} after the entry — one entry per line",
                extra.kind.describe()
            ));
        }
    }
    Ok(match kind {
        DatasetKind::Prefix => DatasetData::Prefix(PrefixSet::new(prefixes)),
        DatasetKind::Asn => DatasetData::Asn(AsnSet::with_members(asns)),
        DatasetKind::Community => {
            let set = CommunitySet::with_patterns(communities, patterns);
            set.check_pattern_scan()?;
            DatasetData::Community(set)
        }
    })
}

/// The ASNs of a `with prepend "..."` assertion: whitespace-separated
/// asplain (`43646981`) or asdot (`666.5`, RFC 5396) numbers, 1 to
/// [`crate::engine::MAX_PREPEND_ASNS`] of them, none of them AS 0.
pub(super) fn parse_prepend_path(text: &str) -> Result<Vec<u32>, String> {
    let asns = text
        .split_whitespace()
        .map(|word| {
            let asn = match word.split_once('.') {
                Some((high, low)) => high
                    .parse::<u16>()
                    .ok()
                    .zip(low.parse::<u16>().ok())
                    .map(|(high, low)| (u32::from(high) << 16) | u32::from(low)),
                None => word.parse::<u32>().ok(),
            };
            match asn {
                Some(0) => Err("AS 0 cannot be prepended (RFC 7607)".to_string()),
                Some(asn) => Ok(asn),
                None => Err(format!("`{word}` is not an ASN")),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    if asns.is_empty() {
        return Err("no ASNs; use `without prepend` to assert none".to_string());
    }
    if asns.len() > crate::engine::MAX_PREPEND_ASNS {
        return Err(format!(
            "{} ASNs; a route takes at most {}",
            asns.len(),
            crate::engine::MAX_PREPEND_ASNS
        ));
    }
    Ok(asns)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADR_EXAMPLE: &str = r"
prefix-set customers { 10.10.0.0/16 ge 24 le 28, 192.0.2.0/24 }
community-set tagged { 65000:100, 65000:200 }

policy customer-in(peer_lp: u32) {
    term rpki-guard {
        if route.rpki == invalid { reject }
    }
    term customer-routes {
        if route.prefix in customers && route.communities has 65000:100 {
            set local-pref peer_lp;
            add community 65001:999;
            accept
        }
    }
    term bogon-guard { if apply(bogon-filter) { reject } }
}

policy bogon-filter {
    term bogons {
        if route.prefix == 0.0.0.0/8 { accept }
    }
    term not-a-bogon { reject }
}

test customer-in-accepts-tagged {
    route { prefix 10.10.1.0/24; communities [65000:100]; rpki valid }
    expect customer-in(200) == accept with local-pref 200
}
";

    #[test]
    fn parses_the_adr_example() {
        let (file, diags) = parse(ADR_EXAMPLE);
        assert!(diags.is_empty(), "{diags:#?}");
        assert_eq!(file.prefix_sets.len(), 1);
        assert_eq!(file.prefix_sets[0].entries.len(), 2);
        assert_eq!(file.prefix_sets[0].entries[0].ge, Some(24));
        assert_eq!(file.prefix_sets[0].entries[0].le, Some(28));
        assert_eq!(file.community_sets.len(), 1);
        assert_eq!(file.policies.len(), 2);
        assert_eq!(file.policies[0].params.len(), 1);
        assert_eq!(file.policies[0].terms.len(), 3);
        assert_eq!(file.tests.len(), 1);
        assert_eq!(file.tests[0].expects.len(), 1);
    }

    #[test]
    fn operator_precedence_not_binds_tighter_than_and_than_or() {
        let (file, diags) = parse(
            "policy p { term t { if !route.rpki == valid && route.med <= 5 || apply(q) { accept } } }",
        );
        // `!` applies to the comparison, not the whole conjunction:
        // ((!(rpki==valid)) && (med<=5)) || apply(q)
        assert!(diags.is_empty(), "{diags:#?}");
        let Stmt::If(if_stmt) = &file.policies[0].terms[0].stmts[0] else {
            panic!("expected if")
        };
        let Expr::Or(lhs, rhs) = &if_stmt.branches[0].cond else {
            panic!("top must be Or, got {:?}", if_stmt.branches[0].cond)
        };
        assert!(matches!(**rhs, Expr::Apply { .. }));
        let Expr::And(not_side, med_side) = &**lhs else {
            panic!("lhs must be And")
        };
        assert!(matches!(**not_side, Expr::Not(..)));
        assert!(matches!(**med_side, Expr::Cmp { .. }));
    }

    #[test]
    fn reports_multiple_errors_in_one_pass() {
        let src = "\
policy first { term t { if route.rpki = valid { reject } } }
policy second { term t { flarp } }
";
        let (file, diags) = parse(src);
        assert!(
            diags.len() >= 2,
            "want one error per broken policy, got {diags:#?}"
        );
        // Both policies attempted; neither silently swallowed the file.
        assert!(file.policies.len() <= 2);
    }

    #[test]
    fn rejects_host_bits_and_oversized_communities() {
        let (_, diags) = parse("prefix-set s { 10.0.0.1/24 }");
        assert_eq!(diags.len(), 1);
        assert!(diags[0].message.contains("host bits"), "{diags:#?}");

        let (_, diags) = parse("community-set c { 70000:1 }");
        assert_eq!(diags.len(), 1);
        assert!(diags[0].message.contains("fit in u16"), "{diags:#?}");
    }

    #[test]
    fn well_known_community_names_parse() {
        let (file, diags) = parse("community-set c { NO_EXPORT, BLACKHOLE }");
        assert!(diags.is_empty(), "{diags:#?}");
        assert_eq!(file.community_sets[0].entries.len(), 2);
        assert_eq!(
            file.community_sets[0].entries[0].node,
            CommunityMember::Exact(CommunityMatch::Standard {
                value: rustbgpd_wire::COMMUNITY_NO_EXPORT
            })
        );
    }

    #[test]
    fn parses_ext_and_large_community_forms() {
        let (file, diags) =
            parse("community-set c { RT:65001:100, RO:192.0.2.1:5, 65000:1:2, LC:65000:3:4 }");
        assert!(diags.is_empty(), "{diags:#?}");
        let (entries, patterns) = split_community_members(
            file.community_sets[0]
                .entries
                .iter()
                .map(|entry| &entry.node),
        );
        assert_eq!(patterns, Vec::<CommunityPattern>::new());
        assert_eq!(
            entries,
            [
                CommunityMatch::RouteTarget {
                    global: 65001,
                    local: 100
                },
                CommunityMatch::RouteOrigin {
                    global: u32::from(Ipv4Addr::new(192, 0, 2, 1)),
                    local: 5
                },
                CommunityMatch::LargeCommunity {
                    global_admin: 65000,
                    local_data1: 1,
                    local_data2: 2
                },
                CommunityMatch::LargeCommunity {
                    global_admin: 65000,
                    local_data1: 3,
                    local_data2: 4
                },
            ]
        );
    }

    #[test]
    fn else_branch_and_bare_actions_parse() {
        let src = "policy p { term t { set med 5; if route.med >= 10 { accept } else { add community 65000:1; reject } } }";
        let (file, diags) = parse(src);
        assert!(diags.is_empty(), "{diags:#?}");
        let term = &file.policies[0].terms[0];
        assert_eq!(term.stmts.len(), 2);
        let Stmt::If(if_stmt) = &term.stmts[1] else {
            panic!("expected if")
        };
        assert_eq!(
            if_stmt.else_body.as_ref().map(|other| other.body.len()),
            Some(2)
        );
    }
}
