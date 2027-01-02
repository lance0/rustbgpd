//! BIRD 2/3 configuration structural frontend.
//!
//! A small scanner splits the file into brace/statement events (string-
//! and comment-aware, line-tracked); a frame stack then walks
//! `protocol bgp` / `template bgp` bodies and their `ipv4`/`ipv6`
//! channels. The filter language (`filter`/`function` blocks, inline
//! `import filter { ... }`, `export where ...`) is reported for `.rpol`
//! hand-translation, never guessed at.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroU16;

use super::{
    FamilyLimit, FamilySource, GENERIC_GUIDANCE, Group, LimitNote, MaxPrefixAction, Model,
    Neighbor, RPOL_GUIDANCE, Skip, VRF_GUIDANCE, host_port,
};

const INCLUDE_GUIDANCE: &str = "BIRD imports are deliberately single-file; flatten all referenced \
                                 files into one source before importing";
const FLOWSPEC_GUIDANCE: &str = "FlowSpec is outside the structural subset. If you set [flowspec] \
    validation = \"rfc9117\", even an iBGP rule with an empty AS_PATH needs a covering unicast \
    route, which BIRD's `validate` does not require";

const BGP_BFD_GUIDANCE: &str = "BIRD BGP bfd uses the separate protocol bfd interface/multihop timers and can act gracefully; rustbgpd needs named [[bfd_profiles]] entries and bfd = { profile = ... } per neighbor, and BFD-down always ends the session without graceful mode — copy the effective timers by hand";
const KERNEL_GUIDANCE: &str = "BIRD protocol kernel exports its routing table through export filters and can set per-route krt_prefsrc; rustbgpd [[fib_tables]] installs only selected Loc-RIB best BGP routes into a Linux table using table_id, metric, preferred_sources (one IPv4/IPv6 source list per table), allowed_neighbors or allowed_peer_groups, max_routes and policy, with no per-route preferred source — carry over by hand";
const STATIC_GUIDANCE: &str = "BIRD protocol static routes feed BIRD's routing table and can feed IGP or export filters; rustbgpd [[networks]] originates fixed prefixes with communities, local_pref, med and next_hop and has no static-route install or route-table condition — carry over by hand";
const NEXT_HOP_GUIDANCE: &str = "BIRD resolves next hops through its IGP table and gateway mode; rustbgpd can watch Linux main-table routes for listed next-hop ranges in [global.next_hop_tracking] (IPv4/IPv6 ranges; pure Linux route reflector only, refused with route_server_client or [[fib_tables]]). BIRD tables and gateway mode are not inferred; set the ranges and any policy by hand";
const BMP_GUIDANCE: &str = "BIRD BMP monitoring is not mapped automatically: configure [bmp] and [[bmp.collectors]] with numeric address IP:port and monitor views (rib_in_pre, rib_in_post, rib_out_post, loc_rib) by hand; BIRD tx buffer limit has no rustbgpd setting";

#[derive(Debug)]
enum Event {
    /// `...;` statement (semicolon stripped).
    Stmt {
        line: usize,
        text: String,
    },
    /// `... {` block header (brace stripped).
    Open {
        line: usize,
        header: String,
    },
    Close,
}

/// Split the input into statement/brace events. Tracks `"` strings,
/// `#` / `//` line comments, and `/* */` block comments.
///
/// Two BIRD spellings reuse the block/statement punctuation inside an
/// expression and must not be read as structure:
///
/// - prefix-set range suffixes — `[ 0.0.0.0/8{8,32}, 10.0.0.0/8{8,32} ]` —
///   where `{`/`}` are part of the set literal, not a block. Splitting there
///   reported one `define` as one entry per member plus a trailing bare `]`.
/// - `;`-separated declaration lists — `function f (int a; int b)` and the
///   `filter f\nint i;\n{` local-variable form — where `;` separates
///   declarations instead of terminating a statement. Splitting there
///   reported the header in fragments and left the following `{` with an
///   empty header.
///
/// Both are handled with depth counters rather than a real expression parser.
/// Each counter clears at one token — a bracket run at the next `;`, a paren
/// run at the next `{` or `}` — and that token need not be on the same line.
/// An unterminated `[` or `(` in unexpected input therefore absorbs the text up
/// to its reset, including whatever construct that text belonged to. The reach
/// is that one token and no further: the scanner resumes normally after it, and
/// a session lost that way is refused rather than half-translated. Both bounds
/// are pinned by `bird_stray_punctuation_recovers_at_the_next_reset_token` in
/// `crates/cli/tests/config_import.rs`.
#[expect(
    clippy::too_many_lines,
    reason = "one stateful scan keeps string, comment, and delimiter recovery ordering together"
)]
fn scan(input: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let mut buf = String::new();
    let mut buf_line = 1;
    let mut line = 1;
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut bracket_depth = 0_u32;
    let mut paren_depth = 0_u32;
    while let Some(c) = chars.next() {
        if c == '\n' {
            line += 1;
            if !buf.is_empty() {
                buf.push(' ');
            }
            continue;
        }
        if in_string {
            buf.push(c);
            if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                if buf.trim().is_empty() {
                    buf_line = line;
                }
                in_string = true;
                buf.push(c);
            }
            '#' => {
                while chars.peek().is_some_and(|&n| n != '\n') {
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'/') => {
                while chars.peek().is_some_and(|&n| n != '\n') {
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if n == '\n' {
                        line += 1;
                    }
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            '[' => {
                if buf.trim().is_empty() {
                    buf_line = line;
                }
                bracket_depth += 1;
                buf.push(c);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                buf.push(c);
            }
            '(' => {
                if buf.trim().is_empty() {
                    buf_line = line;
                }
                paren_depth += 1;
                buf.push(c);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                buf.push(c);
            }
            // Inside a set literal these are a prefix-range suffix.
            '{' | '}' if bracket_depth > 0 => buf.push(c),
            '{' => {
                events.push(Event::Open {
                    line: buf_line,
                    header: buf.trim().to_owned(),
                });
                buf.clear();
                paren_depth = 0;
            }
            '}' => {
                // BIRD requires `};` after blocks; there is no pending
                // statement text at a close brace in valid input.
                buf.clear();
                paren_depth = 0;
                events.push(Event::Close);
            }
            // Inside a parameter or declaration list this separates
            // declarations rather than terminating a statement.
            ';' if paren_depth > 0 => buf.push(c),
            ';' => {
                let text = buf.trim();
                if !text.is_empty() {
                    events.push(Event::Stmt {
                        line: buf_line,
                        text: text.to_owned(),
                    });
                }
                buf.clear();
                bracket_depth = 0;
            }
            other => {
                if buf.trim().is_empty() && !other.is_whitespace() {
                    buf_line = line;
                }
                buf.push(other);
            }
        }
    }
    events
}

/// Resolve both switches before choosing the egress defaults. A template can
/// set either one and a member can override the other.
#[derive(Debug, Default, Clone, Copy)]
pub struct Communities {
    pub rs_client: Option<bool>,
    pub interpret: Option<bool>,
}

impl Communities {
    pub(super) fn inherit(&mut self, parent: Self) {
        self.rs_client = self.rs_client.or(parent.rs_client);
        self.interpret = self.interpret.or(parent.interpret);
    }
}

fn community_switch(model: &mut Model, acc: &mut BgpAcc, line: usize, words: &[&str]) {
    let value = match &words[2..] {
        [] | ["on" | "yes" | "true"] => Some(true),
        ["off" | "no" | "false"] => Some(false),
        [number] => number.parse::<u32>().ok().map(|n| n != 0),
        _ => None,
    };
    if value.is_none() {
        skip(
            model,
            line,
            &format!("{}: {} {} <expression>", scope(acc), words[0], words[1]),
            "unresolved switch; review route_server_client and interpret_rfc1997 by hand",
        );
    }
    // Do not inherit transparency or disable suppression on a guess.
    if words[0] == "rs" {
        acc.communities.rs_client = Some(value.unwrap_or(false));
    } else {
        acc.communities.interpret = Some(value.unwrap_or(true));
    }
}

/// Accumulator for one `protocol bgp` / `template bgp` body.
#[derive(Default)]
struct BgpAcc {
    name: String,
    line: usize,
    template: bool,
    from: Option<String>,
    communities: Communities,
    address: Option<String>,
    remote_asn: Option<u32>,
    local_asn: Option<u32>,
    options: super::Options,
    local_address: super::LocalAddress,
    route_reflector_client: Option<bool>,
    cluster_id: Option<String>,
    graceful_restart: Option<bool>,
    description: Option<String>,
    hold_time: Option<u16>,
    keepalive: Option<u16>,
    families: Vec<String>,
    ipv4_limit: Option<FamilyLimit>,
    ipv6_limit: Option<FamilyLimit>,
    auth_present: bool,
    admin_down: Option<bool>,
    /// At least one source channel block or statement named an unsupported family.
    unsupported_channel: bool,
    /// `vrf "NAME"` is true, `vrf default` false.
    vrf: Option<bool>,
}

/// One `protocol rpki`.
#[derive(Default)]
struct RpkiAcc {
    line: usize,
    name: String,
    host: Option<String>,
    port: Option<u16>,
    /// Refresh, retry and expire.
    intervals: [Option<u64>; 3],
    disabled: bool,
    /// Why this cache cannot be emitted.
    refused: Option<String>,
    tables: BTreeSet<String>,
}

impl RpkiAcc {
    fn set_port(&mut self, port: &str) {
        self.port = port.parse().ok().filter(|port| *port > 0);
        if self.port.is_none() {
            self.refused = Some("its port is not a plain number".to_owned());
        }
    }
}

enum Frame {
    Bgp(Box<BgpAcc>),
    /// `ipv4`/`ipv6` channel inside a bgp body; true = IPv6.
    Channel(bool),
    Rpki(Box<RpkiAcc>),
    /// `transport tcp` block or table channel inside a rpki body.
    RpkiBlock,
    /// Body of an already-reported (or benign) block.
    Ignore,
}

/// Copy-out discriminant of the innermost frame, so event handlers can
/// borrow the stack fresh without fighting a live `last_mut` borrow.
#[derive(Clone, Copy)]
enum Ctx {
    Top,
    Bgp,
    Channel(bool),
    Rpki,
    RpkiBlock,
    Ignore,
}

fn ctx(stack: &[Frame]) -> Ctx {
    match stack.last() {
        None => Ctx::Top,
        Some(Frame::Bgp(_)) => Ctx::Bgp,
        Some(Frame::Channel(ipv6)) => Ctx::Channel(*ipv6),
        Some(Frame::Rpki(_)) => Ctx::Rpki,
        Some(Frame::RpkiBlock) => Ctx::RpkiBlock,
        Some(Frame::Ignore) => Ctx::Ignore,
    }
}

// Only earlier, unambiguous scalar definitions are usable in structural
// fields. Never expand arbitrary text, expressions or strings into the report.
#[derive(Default)]
struct Constants(HashMap<String, Option<String>>);

impl Constants {
    /// Record one `define`; true when it is a unique literal scalar that the
    /// importer can resolve in BGP settings. Anything else stays a report
    /// entry because it is genuinely not translated.
    fn record(&mut self, text: &str) -> bool {
        let Some((name, value)) = text.strip_prefix("define").and_then(|s| s.split_once('='))
        else {
            return false;
        };
        let name = name.trim();
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        let value = value.trim();
        let literal = value.parse::<IpAddr>().is_ok()
            || (value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok());
        if !literal || self.0.contains_key(name) {
            self.0.insert(name.to_owned(), None);
            return false;
        }
        self.0.insert(name.to_owned(), Some(value.to_owned()));
        true
    }

    fn resolve<'a>(&'a self, token: &'a str) -> &'a str {
        self.0
            .get(token)
            .and_then(Option::as_deref)
            .unwrap_or(token)
    }
}

#[must_use]
pub fn parse(input: &str) -> Model {
    let mut model = Model::default();
    let mut stack: Vec<Frame> = Vec::new();
    let mut vrf_templates: HashSet<String> = HashSet::new();
    let mut roa_tables: BTreeSet<String> = BTreeSet::new();
    let mut constants = Constants::default();

    for event in scan(input) {
        match event {
            // A block whose header is empty carries no information to
            // report: it is the body of a construct whose header BIRD
            // already ended with a `;` (`filter f` / `function f(...)`
            // followed by a local-declaration list). That header was
            // reported as its own entry at its own line; an entry with a
            // blank stanza here would be pure noise. Still framed, so
            // brace balance is unaffected.
            Event::Open { header, .. } if header.is_empty() => stack.push(Frame::Ignore),
            Event::Open { line, header } => {
                let frame = match ctx(&stack) {
                    Ctx::Top => top_open(&mut model, line, &header),
                    Ctx::Bgp => {
                        let Some(Frame::Bgp(acc)) = stack.last_mut() else {
                            unreachable!("ctx said Bgp");
                        };
                        bgp_open(&mut model, acc, line, &header)
                    }
                    // Inline `import filter { ... }` blocks and the like.
                    Ctx::Channel(_) => {
                        let guidance =
                            if header.starts_with("import") || header.starts_with("export") {
                                RPOL_GUIDANCE
                            } else {
                                GENERIC_GUIDANCE
                            };
                        skip(&mut model, line, &format!("{header} {{ ... }}"), guidance);
                        Frame::Ignore
                    }
                    Ctx::Rpki => match header.as_str() {
                        "transport tcp" | "roa4" | "roa6" | "aspa" => Frame::RpkiBlock,
                        _ => {
                            if let Some(Frame::Rpki(acc)) = stack.last_mut() {
                                acc.refused = Some(format!(
                                    "`{header}` is not translated, nor are its user and keys; \
                                     rustbgpd connects to caches over plain TCP only"
                                ));
                            }
                            Frame::Ignore
                        }
                    },
                    Ctx::RpkiBlock | Ctx::Ignore => Frame::Ignore,
                };
                stack.push(frame);
            }
            Event::Stmt { line, text } => {
                if text.split_whitespace().next() == Some("include") {
                    skip(&mut model, line, &text, INCLUDE_GUIDANCE);
                    continue;
                }
                match ctx(&stack) {
                    Ctx::Top => top_stmt(&mut model, &mut constants, line, &text),
                    Ctx::Bgp => {
                        let Some(Frame::Bgp(acc)) = stack.last_mut() else {
                            unreachable!("ctx said Bgp");
                        };
                        bgp_stmt(&mut model, acc, &constants, line, &text);
                    }
                    Ctx::Channel(ipv6) => channel_stmt(&mut model, &mut stack, ipv6, line, &text),
                    Ctx::Rpki | Ctx::RpkiBlock => {
                        let acc = stack.iter_mut().rev().find_map(|frame| match frame {
                            Frame::Rpki(acc) => Some(acc),
                            _ => None,
                        });
                        if let Some(acc) = acc {
                            rpki_stmt(&mut model, acc, &constants, line, &text);
                        }
                    }
                    Ctx::Ignore => {}
                }
            }
            Event::Close => match stack.pop() {
                Some(Frame::Bgp(mut acc)) => {
                    let inherited = acc.from.as_ref().is_some_and(|t| vrf_templates.contains(t));
                    if !acc.vrf.unwrap_or(inherited) {
                        acc.vrf = None;
                    } else if acc.template {
                        vrf_templates.insert(acc.name.clone());
                    } else {
                        let stanza = format!("{}: session in a VRF", scope(&acc));
                        skip(&mut model, acc.line, &stanza, VRF_GUIDANCE);
                        continue;
                    }
                    finalize_bgp(&mut model, *acc);
                }
                Some(Frame::Rpki(acc)) => finalize_rpki(&mut model, *acc, &mut roa_tables),
                _ => {}
            },
        }
    }
    model
}

fn skip(model: &mut Model, line: usize, stanza: &str, guidance: impl Into<String>) {
    // Fold indentation runs from multiline stanzas for the single-line report.
    let mut stanza = stanza.split_whitespace().collect::<Vec<_>>().join(" ");
    super::redact_secret_line(&mut stanza);
    model.skips.push(Skip {
        line: Some(line),
        stanza,
        guidance: guidance.into(),
    });
}

fn top_open(model: &mut Model, line: usize, header: &str) -> Frame {
    let words: Vec<&str> = header.split_whitespace().collect();
    match words.as_slice() {
        ["protocol" | "template", "bgp", rest @ ..] => {
            let template = words[0] == "template";
            let name = rest
                .first()
                .copied()
                .map(unquote_symbol)
                .unwrap_or_default();
            let from = rest
                .iter()
                .position(|w| *w == "from")
                .and_then(|i| rest.get(i + 1))
                .map(|s| unquote_symbol(s));
            Frame::Bgp(Box::new(BgpAcc {
                name,
                line,
                template,
                from,
                ..BgpAcc::default()
            }))
        }
        // Pure interface-scanner boilerplate; nothing to translate.
        ["protocol", "device", ..] => Frame::Ignore,
        ["protocol", "rpki", rest @ ..] => Frame::Rpki(Box::new(RpkiAcc {
            line,
            name: rest
                .first()
                .copied()
                .map(unquote_symbol)
                .unwrap_or_default(),
            refused: (rest.contains(&"from"))
                .then(|| "the settings of its template are not read".to_owned()),
            ..RpkiAcc::default()
        })),
        ["protocol", "bmp", ..] => {
            skip(
                model,
                line,
                &format!("protocol bmp {}", words.get(2).unwrap_or(&"")),
                BMP_GUIDANCE,
            );
            Frame::Ignore
        }
        ["protocol", "bfd", ..] => {
            skip(
                model,
                line,
                &format!("protocol bfd {}", words.get(2).unwrap_or(&"")),
                BGP_BFD_GUIDANCE,
            );
            Frame::Ignore
        }
        ["protocol", "kernel", ..] => {
            skip(
                model,
                line,
                &format!("protocol kernel {}", words.get(2).unwrap_or(&"")),
                KERNEL_GUIDANCE,
            );
            Frame::Ignore
        }
        ["protocol", "static", ..] => {
            skip(
                model,
                line,
                &format!("protocol static {}", words.get(2).unwrap_or(&"")),
                STATIC_GUIDANCE,
            );
            Frame::Ignore
        }
        ["protocol", kind, ..] => {
            skip(
                model,
                line,
                &format!("protocol {kind} {}", words.get(2).unwrap_or(&"")),
                format!(
                    "BIRD `{kind}` protocol is outside the BGP structural subset; \
                     carry over by hand"
                ),
            );
            Frame::Ignore
        }
        ["filter" | "function", ..] => {
            skip(model, line, header, RPOL_GUIDANCE);
            Frame::Ignore
        }
        _ => {
            skip(model, line, header, GENERIC_GUIDANCE);
            Frame::Ignore
        }
    }
}

fn top_stmt(model: &mut Model, constants: &mut Constants, line: usize, text: &str) {
    if let Some(rest) = text.strip_prefix("router id ") {
        model.router_id = Some(constants.resolve(rest.trim()).to_owned());
        return;
    }
    let first = text.split_whitespace().next().unwrap_or("");
    match first {
        "log" | "debug" | "watchdog" | "timeformat" => {}
        "roa4" | "roa6" | "aspa" if text.split_whitespace().nth(1) == Some("table") => {}
        // A `filter`/`function` header that reached the statement path
        // (rather than the block path) declared local variables after its
        // name; it is still the filter to hand-translate, not an unknown
        // structural stanza.
        "filter" | "function" => skip(model, line, text, RPOL_GUIDANCE),
        "define" => {
            if !constants.record(text) {
                skip(
                    model,
                    line,
                    &redacted_define_stanza(text),
                    "only literal AS numbers and IP addresses are resolved in BGP settings; \
                     translate filter constants to .rpol by hand",
                );
            }
        }
        _ => skip(model, line, text, GENERIC_GUIDANCE),
    }
}

fn bgp_open(model: &mut Model, acc: &mut BgpAcc, line: usize, header: &str) -> Frame {
    let words: Vec<&str> = header.split_whitespace().collect();
    match words.as_slice() {
        ["ipv4"] => {
            acc.families.push("ipv4_unicast".to_owned());
            Frame::Channel(false)
        }
        ["ipv6"] => {
            acc.families.push("ipv6_unicast".to_owned());
            Frame::Channel(true)
        }
        _ => {
            if matches!(
                words.first().copied(),
                Some("ipv4" | "ipv6" | "vpn4" | "vpn6" | "flow4" | "flow6" | "evpn")
            ) {
                acc.unsupported_channel = true;
            }
            let guidance = if words.first() == Some(&"bfd") {
                BGP_BFD_GUIDANCE
            } else if matches!(words.first().copied(), Some("flow4" | "flow6")) {
                FLOWSPEC_GUIDANCE
            } else if header.contains("filter") {
                RPOL_GUIDANCE
            } else if matches!(words.as_slice(), ["ipv4" | "ipv6", ..]) {
                "address family outside the structural subset (ipv4/ipv6 unicast only)"
            } else {
                GENERIC_GUIDANCE
            };
            skip(
                model,
                line,
                &format!("{}: {header} {{ ... }}", scope(acc)),
                guidance,
            );
            Frame::Ignore
        }
    }
}

fn scope(acc: &BgpAcc) -> String {
    format!(
        "{} {}",
        if acc.template { "template" } else { "protocol" },
        acc.name
    )
}

/// Settings that ask for what rustbgpd always does. No report entry.
fn matches_rustbgpd(words: &[&str]) -> bool {
    let (setting, on) = match words {
        [setting @ .., "on" | "yes" | "true"] => (setting, true),
        [setting @ .., "off" | "no" | "false"] => (setting, false),
        _ => (words, true), // a bare switch means yes
    };
    if on {
        matches!(
            setting,
            ["med" | "path", "metric"]
                | ["enable", "route", "refresh"]
                | ["enable", "enhanced", "route", "refresh"]
                | ["enable", "extended", "messages"]
                | ["enable", "as4"]
                | ["capabilities"]
                | ["enforce", "first", "as"]
        )
    } else {
        matches!(
            setting,
            ["igp", "metric"]
                | ["prefer", "older"]
                | ["allow", "as", "sets"]
                | ["advertise" | "require", "hostname"]
                | ["long", "lived", "graceful", "restart"]
                | ["require", "route" | "enhanced" | "extended" | "as4", ..]
        )
    }
}

fn bgp_guidance(words: &[&str]) -> &'static str {
    match words {
        ["neighbor", "as", _] | ["neighbor", _] => {
            "combine the address and AS in each protocol: `neighbor <ip> as <asn>`"
        }
        ["direct", ..] => "rustbgpd does not require a directly connected peer",
        ["multihop", ..] => {
            "rustbgpd permits multihop; the outbound hop limit is not translated to GTSM"
        }
        ["connect", "delay", ..] | ["error", "wait" | "forget", ..] => {
            "rustbgpd uses its own connection retry backoff"
        }
        ["startup", "hold", "time", ..] => "rustbgpd waits a fixed 240 s for the peer's OPEN",
        ["min", "hold", "time", ..] => "set min_hold_time to this value by hand",
        ["min", "keepalive", "time", ..] => {
            "rustbgpd has no such setting; min_hold_time set to three times this value has the \
             same effect"
        }
        ["allow", "local", "as", ..] => {
            "rustbgpd always limits how often its own AS may appear: set allow_own_as to 1 to 10"
        }
        ["allow", "as", "sets", ..] => {
            "rustbgpd treats a route with an AS_SET as withdrawn and has no switch to accept it; \
             replace such aggregates with ordinary AS sequences"
        }
        ["prefer", "older", ..] => {
            "on tied eBGP paths rustbgpd compares router IDs, never age; set LOCAL_PREF in import \
             policy to favor a path"
        }
        ["default", "bgp_med", ..] => {
            "rustbgpd counts a missing MED as zero; in import policy, set MED on routes without \
             one (`!exists route.med`)"
        }
        ["med", "metric", ..] | ["deterministic", "med", ..] => {
            "rustbgpd compares MED across all neighboring ASes, in any order of arrival"
        }
        ["path", "metric", ..] => "rustbgpd always compares AS path length",
        ["igp", "metric", ..] => {
            "rustbgpd ignores IGP cost; set LOCAL_PREF in import policy to favor an exit. [global.next_hop_tracking] only withholds routes whose watched next hop disappears, it does not rank IGP cost"
        }
        ["graceful", "restart", "aware"] => super::HELPER_GUIDANCE,
        ["graceful", "restart", "time", ..] => "set gr_restart_time (1 to 4095) by hand",
        ["max", "graceful", "restart", "time", ..] => {
            "set gr_peer_restart_time_max to this value by hand"
        }
        ["min", "graceful", "restart", "time", ..] => {
            "rustbgpd has no lower bound for the restart time that a peer offers"
        }
        ["long", "lived", ..] | ["min" | "max", "long", "lived", ..] => {
            "rustbgpd offers no LLGR unless llgr_stale_time > 0; set it by hand to keep routes \
             beyond the restart time"
        }
        [
            "enable" | "require",
            "route" | "enhanced" | "extended" | "as4",
            ..,
        ] => "rustbgpd always offers this capability and cannot require it",
        ["capabilities", ..] => "rustbgpd always sends capabilities",
        ["advertise" | "require", "hostname", ..] => "rustbgpd does not send or require a hostname",
        ["enforce", "first", "as", ..] => {
            "rustbgpd treats an eBGP route with another first AS as withdrawn; only role = \
             \"route_server_client\", for a session to a route server, turns this check off"
        }
        ["bfd", ..] => BGP_BFD_GUIDANCE,
        ["flow4" | "flow6", ..] => FLOWSPEC_GUIDANCE,
        _ => GENERIC_GUIDANCE,
    }
}

#[expect(clippy::too_many_lines, reason = "one arm per BIRD statement")]
fn bgp_stmt(model: &mut Model, acc: &mut BgpAcc, constants: &Constants, line: usize, text: &str) {
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        ["ipv4"] => acc.families.push("ipv4_unicast".to_owned()),
        ["ipv6"] => acc.families.push("ipv6_unicast".to_owned()),
        ["source", "address", values @ ..] | ["local", values @ ..] if !values.is_empty() => {
            let mut opts = values;
            if words[0] == "local"
                && let [rest @ .., "as", value] = values
            {
                let Ok(asn) = constants.resolve(value).parse::<u32>() else {
                    skip(model, line, text, GENERIC_GUIDANCE);
                    return;
                };
                model.local_asn.get_or_insert(asn);
                acc.local_asn = Some(asn);
                opts = rest;
            }
            if let [first, tail @ ..] = opts
                && *first != "port"
            {
                let literal = matches!(tail, [] | ["port", _]).then(|| constants.resolve(first));
                if !acc.local_address.set(literal) {
                    skip(
                        model,
                        line,
                        &format!("{}: {text}", scope(acc)),
                        super::SOURCE_GUIDANCE,
                    );
                    return;
                }
                opts = tail;
            }
            warn_untranslated_port_opts(model, &scope(acc), line, "local", opts);
        }
        ["neighbor", "range", ..] => skip(
            model,
            line,
            &format!("{}: {text}", scope(acc)),
            "dynamic neighbor range: declare via rustbgpd [[dynamic_neighbors]] by hand",
        ),
        ["neighbor", rest @ ..] if rest.len() >= 3 && rest[rest.len() - 2] == "as" => {
            if let Ok(asn) = constants.resolve(rest[rest.len() - 1]).parse::<u32>() {
                let mut opts = &rest[1..rest.len() - 2];
                if let ["port", port] = opts
                    && let Ok(port) = constants.resolve(port).parse::<NonZeroU16>()
                {
                    acc.options.remote_port = Some(port.get());
                    opts = &[];
                }
                warn_untranslated_port_opts(model, &scope(acc), line, "neighbor", opts);
                acc.address = Some(constants.resolve(rest[0]).to_owned());
                acc.remote_asn = Some(asn);
                acc.line = line;
                return;
            }
            skip(model, line, text, GENERIC_GUIDANCE);
        }
        ["description", ..] => {
            acc.description = Some(unquote(&text["description".len()..]));
        }
        ["hold", "time", value] => match value.parse() {
            Ok(hold) => acc.hold_time = Some(hold),
            Err(_) => skip(model, line, text, GENERIC_GUIDANCE),
        },
        ["allow", "local", "as", times] if matches!(times.parse(), Ok(0..=10_u8)) => {
            acc.options.allow_own_as = times.parse().ok();
        }
        ["keepalive", "time", value] => match value.parse() {
            Ok(keepalive) => acc.keepalive = Some(keepalive),
            Err(_) => skip(model, line, text, GENERIC_GUIDANCE),
        },
        ["password", ..] => acc.auth_present = true,
        ["graceful", "restart"] | ["graceful", "restart", "on" | "yes" | "true"] => {
            acc.graceful_restart = Some(true);
        }
        ["graceful", "restart", "off" | "no" | "false"] => acc.graceful_restart = Some(false),
        ["connect", "retry", "time", secs]
            if (acc.options).set_connect_retry_time(
                constants.resolve(secs).parse().ok(),
                &mut model.warnings,
            ) => {}
        ["passive"] | ["passive", "yes" | "on" | "true"] => acc.options.passive = Some(true),
        ["passive", "no" | "off" | "false"] => acc.options.passive = Some(false),
        // BIRD switch syntax: a bare `disabled` means yes.
        ["disabled"] | ["disabled", "yes" | "on" | "true"] => acc.admin_down = Some(true),
        ["disabled", "no" | "off" | "false"] => acc.admin_down = Some(false),
        ["rr", "client"] | ["rr", "client", "on" | "yes" | "true"] => {
            acc.route_reflector_client = Some(true);
        }
        ["rr", "client", "off" | "no" | "false"] => {
            acc.route_reflector_client = Some(false);
        }
        ["rr", "cluster", "id", value] => {
            acc.cluster_id = Some(constants.resolve(value).to_owned());
        }
        ["vrf", name] => acc.vrf = Some(*name != "default"),
        ["rs", "client", ..] | ["interpret", "communities", ..] => {
            community_switch(model, acc, line, &words);
        }
        _ if matches_rustbgpd(&words) => {}
        _ => {
            if matches!(
                words.first().copied(),
                Some("ipv4" | "ipv6" | "vpn4" | "vpn6" | "flow4" | "flow6" | "evpn")
            ) {
                acc.unsupported_channel = true;
            }
            skip(
                model,
                line,
                &format!("{}: {text}", scope(acc)),
                bgp_guidance(&words),
            );
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "channel options and family limits stay in source order"
)]
fn channel_stmt(model: &mut Model, stack: &mut [Frame], ipv6: bool, line: usize, text: &str) {
    let words: Vec<&str> = text.split_whitespace().collect();
    let acc_scope = stack
        .iter()
        .rev()
        .find_map(|f| match f {
            Frame::Bgp(acc) => Some(scope(acc)),
            _ => None,
        })
        .unwrap_or_default();
    match words.as_slice() {
        // The report covers the generated eBGP gate even for explicit `all`.
        ["import" | "export", "all"] => {}
        ["secondary", ..] => skip(
            model,
            line,
            &format!("{acc_scope}: {text}"),
            "BIRD `secondary` closely maps to rustbgpd `per_client_best = true` on a \
             route-server client (which requires `route_server_client = true`). BIRD needs a \
             `sorted` table and tries later routes until the export filter accepts one; \
             rustbgpd advertises the best export-policy-allowed candidate and ignores \
             `per_client_best` on families using Add-Path — set it by hand if intended",
        ),
        ["import", "table", "on"] => skip(
            model,
            line,
            &format!("{acc_scope}: {text}"),
            super::RETAIN_GUIDANCE,
        ),
        ["export", "table", "on"] => skip(
            model,
            line,
            &format!("{acc_scope}: {text}"),
            "BIRD retained export table is operational state; no policy translation is needed",
        ),
        ["import", "limit", value, rest @ ..] => {
            if let Ok(limit) = value.parse::<u32>() {
                let (action, note) = match rest {
                    // BIRD 2/3 default when no action is specified is `disable`,
                    // which matches rustbgpd's default `shutdown`.
                    [] | ["action", "disable"] => (MaxPrefixAction::Shutdown, None),
                    ["action", "block"] => (MaxPrefixAction::Block, None),
                    ["action", "warn"] => (MaxPrefixAction::Warning, None),
                    ["action", "restart"] => (
                        MaxPrefixAction::Shutdown,
                        Some(LimitNote::BirdRestart { line, limit }),
                    ),
                    other => (
                        MaxPrefixAction::Shutdown,
                        Some(LimitNote::BirdUnknownTail {
                            line,
                            tail: other.join(" "),
                        }),
                    ),
                };
                if let Some(Frame::Bgp(acc)) =
                    stack.iter_mut().rev().find(|f| matches!(f, Frame::Bgp(_)))
                {
                    let pair = Some(FamilyLimit {
                        limit,
                        line,
                        action: Some(action),
                        note,
                    });
                    if ipv6 {
                        acc.ipv6_limit = pair;
                    } else {
                        acc.ipv4_limit = pair;
                    }
                }
                return;
            }
            skip(
                model,
                line,
                &format!("{acc_scope}: {text}"),
                GENERIC_GUIDANCE,
            );
        }
        ["export", "limit", ..] => {
            let family = if ipv6 { "ipv6" } else { "ipv4" };
            skip(
                model,
                line,
                &format!("{acc_scope}: {text}"),
                format!(
                    "set max_prefixes_out_{family}_unicast by hand; it withholds the excess and \
                     never closes the session"
                ),
            );
        }
        ["import" | "export", ..] => {
            skip(model, line, &format!("{acc_scope}: {text}"), RPOL_GUIDANCE);
        }
        ["table", "master4"] if !ipv6 => {}
        ["table", "master6"] if ipv6 => {}
        ["table", _] => skip(
            model,
            line,
            &format!("{acc_scope}: {text}"),
            "rustbgpd has one table for all neighbors outside VRFs, so the routes of this table \
             mix with those of the others; keep them apart with policy",
        ),
        ["gateway", ..] | ["igp", "table", ..] => skip(
            model,
            line,
            &format!("{acc_scope}: {text}"),
            NEXT_HOP_GUIDANCE,
        ),
        _ => skip(
            model,
            line,
            &format!("{acc_scope}: {text}"),
            GENERIC_GUIDANCE,
        ),
    }
}

/// A statement of `protocol rpki`, its `transport tcp` block or its table channels.
fn rpki_stmt(model: &mut Model, acc: &mut RpkiAcc, constants: &Constants, line: usize, text: &str) {
    let scope = format!("protocol rpki {}", acc.name);
    let words: Vec<&str> = text.split_whitespace().collect();
    let guidance = match words.as_slice() {
        ["disabled"] | ["disabled", "yes" | "on" | "true"] => {
            acc.disabled = true;
            return;
        }
        ["disabled", "no" | "off" | "false"] => {
            acc.disabled = false;
            return;
        }
        ["transport", "tcp"]
        | ["authentication", "none"]
        | ["vrf", "default"]
        | ["roa4" | "roa6" | "aspa"]
        | ["import", "all"]
        | ["debug" | "description", ..]
        | ["ignore", "max", "length", "no" | "off" | "false"] => return,
        ["table", table] => {
            acc.tables.insert((*table).to_owned());
            return;
        }
        ["remote", host, rest @ ..] if matches!(rest, [] | ["port", _]) => {
            acc.host = Some(unquote(constants.resolve(host)));
            if let [_, port] = rest {
                acc.set_port(constants.resolve(port));
            }
            return;
        }
        ["port", port] => {
            acc.set_port(constants.resolve(port));
            return;
        }
        [name @ ("refresh" | "retry" | "expire"), rest @ ..] => {
            let (keep, value) = match rest {
                ["keep", value] => (true, *value),
                [value] => (false, *value),
                _ => (false, ""),
            };
            let value = constants.resolve(value).parse().ok().filter(|v| *v > 0);
            if value.is_none() {
                acc.refused = Some(format!("`{text}`: the interval is not a plain number"));
            }
            let index = usize::from(*name != "refresh") + usize::from(*name == "expire");
            acc.intervals[index] = value;
            if !keep {
                return;
            }
            "value used, but not `keep`: an interval that the cache sends replaces it in \
             rustbgpd. max_expire_interval can shorten the expiry"
        }
        ["vrf", ..] => {
            acc.refused = Some("rustbgpd connects to caches outside VRFs only".to_owned());
            return;
        }
        ["authentication" | "password", ..] => {
            acc.refused = Some(
                "the cache uses TCP MD5; secrets are never imported. Add the cache to \
                 [[rpki.cache_servers]] with md5_password by hand"
                    .to_owned(),
            );
            return;
        }
        ["local", "address", ..] => {
            "rustbgpd cannot set the source address; check that the cache accepts the address \
             that the routing table selects"
        }
        ["min" | "max", "version", ..] => {
            "rustbgpd offers RTR version 2, falls back to version 1 and has no setting for it"
        }
        ["ignore", "max", "length", ..] => {
            "rustbgpd always applies the maximum length of a ROA, so more routes can be invalid \
             than in BIRD"
        }
        ["import", ..] => "rustbgpd uses every record that the cache sends; it has no filter here",
        _ => GENERIC_GUIDANCE,
    };
    skip(model, line, &format!("{scope}: {text}"), guidance);
}

fn finalize_rpki(model: &mut Model, acc: RpkiAcc, roa_tables: &mut BTreeSet<String>) {
    let stanza = format!("protocol rpki {}", acc.name);
    let address = acc
        .host
        .and_then(|host| host_port(&host, acc.port.unwrap_or(323)));
    let refused = if acc.disabled {
        Some("disabled in BIRD, so the cache is not emitted".to_owned())
    } else {
        acc.refused
    };
    let (None, Some(address)) = (&refused, address) else {
        let guidance = refused.map_or_else(
            || super::RPKI_GUIDANCE.to_owned(),
            |reason| format!("cache not emitted: {reason}"),
        );
        skip(model, acc.line, &stanza, guidance);
        return;
    };
    if model.rpki_caches.is_empty() {
        *roa_tables = acc.tables;
    } else if *roa_tables != acc.tables {
        skip(
            model,
            acc.line,
            &stanza,
            "fills other tables than the first cache. rustbgpd validates with the records of all \
             caches together and cannot keep them apart",
        );
    }
    if model
        .rpki_caches
        .iter()
        .any(|cache| cache.address == address)
    {
        let guidance = format!("cache {address} is also in another protocol; emitted once");
        skip(model, acc.line, &stanza, guidance);
        return;
    }
    let cache = super::rpki_cache(&mut model.warnings, address, "refresh", acc.intervals);
    model.rpki_caches.push(cache);
}

fn finalize_bgp(model: &mut Model, acc: BgpAcc) {
    let family_source = if !acc.families.is_empty() {
        FamilySource::Supported
    } else if acc.unsupported_channel {
        FamilySource::UnsupportedOnly
    } else {
        FamilySource::Unspecified
    };
    if let (Some(keepalive), Some(hold)) = (acc.keepalive, acc.hold_time)
        && u32::from(keepalive) != u32::from(hold) / 3
    {
        model.warnings.push(format!(
            "{}: keepalive {keepalive}s is not hold/3 ({hold}/3); rustbgpd always derives \
             keepalive as hold_time/3",
            scope(&acc)
        ));
    }
    let local_asn = acc.local_asn;
    if acc.template {
        model.groups.push(Group {
            name: acc.name,
            parent_group: acc.from,
            bird_communities: acc.communities,
            remote_asn: acc.remote_asn.map(super::RemoteAsn::Number),
            local_asn,
            local_asn_mode: None,
            options: acc.options,
            local_address: acc.local_address,
            omit_local_address: false,
            route_reflector_client: acc.route_reflector_client,
            cluster_id: acc.cluster_id,
            graceful_restart: acc.graceful_restart,
            hold_time: acc.hold_time,
            keepalive: acc.keepalive.map(u32::from),
            families: acc.families,
            family_source,
            omit_families: false,
            ipv4_limit: acc.ipv4_limit,
            ipv6_limit: acc.ipv6_limit,
            max_prefix_action: None,
            auth_present: acc.auth_present,
            admin_down: acc.admin_down,
            admin_down_reason: None,
        });
        return;
    }
    let Some(address) = acc.address else {
        skip(
            model,
            acc.line,
            &format!("{}: no `neighbor <ip> as <asn>` statement", scope(&acc)),
            "protocol declares no static neighbor; not translated",
        );
        return;
    };
    model.neighbors.push(Neighbor {
        address,
        source_line: acc.line,
        remote_asn: acc.remote_asn.map(super::RemoteAsn::Number),
        local_asn,
        local_asn_mode: None,
        options: acc.options,
        local_address: acc.local_address,
        route_reflector_client: acc.route_reflector_client,
        cluster_id: acc.cluster_id,
        graceful_restart: acc.graceful_restart,
        description: acc.description,
        peer_group: acc.from,
        bird_communities: acc.communities,
        hold_time: acc.hold_time,
        keepalive: acc.keepalive.map(u32::from),
        max_prefixes_ipv4_unlimited: false,
        max_prefixes_ipv6_unlimited: false,
        families: acc.families,
        family_source,
        source_name: Some(format!("protocol {}", acc.name)),
        ipv4_limit: acc.ipv4_limit,
        ipv6_limit: acc.ipv6_limit,
        max_prefix_action: None,
        auth_present: acc.auth_present,
        admin_down: acc.admin_down,
        admin_down_reason: None,
        bfd: None,
    });
}

fn warn_untranslated_port_opts(
    model: &mut Model,
    scope: &str,
    line: usize,
    keyword: &str,
    opts: &[&str],
) {
    // Explicit standard BGP port 179 matches rustbgpd's default (`listen_port = 179`
    // and outbound TCP/179).
    if opts.is_empty() || opts == ["port", "179"] {
        return;
    }
    let dropped = opts.join(" ");
    model.warnings.push(format!(
        "{scope}: line {line}: `{keyword}` option(s) `{dropped}` are outside the structural \
         subset; dropped — carry over by hand if needed"
    ));
}

fn redacted_define_stanza(text: &str) -> String {
    let Some(name) = define_symbol(text) else {
        return "define <value omitted>".to_string();
    };
    format!("define {name} <value omitted>")
}

/// Parse the symbol of a BIRD `define` statement without touching anything
/// after the assignment operator. Quoted symbols may contain spaces or `=`;
/// an unterminated quote or a statement without a clean symbol yields `None`
/// so the caller reports no symbol rather than a possible value.
fn define_symbol(text: &str) -> Option<String> {
    let rest = text.strip_prefix("define")?.trim_start();
    let (symbol, after_symbol) =
        if let Some(quote) = rest.chars().next().filter(|c| *c == '\'' || *c == '"') {
            let mut escaped = false;
            let mut closing = None;
            for (offset, ch) in rest.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    closing = Some(offset);
                    break;
                }
            }
            let closing = closing?;
            let symbol = &rest[quote.len_utf8()..closing];
            if symbol.trim().is_empty() {
                return None;
            }
            (symbol, &rest[closing + quote.len_utf8()..])
        } else {
            let end = rest
                .find(|ch: char| ch.is_whitespace() || ch == '=')
                .unwrap_or(rest.len());
            let symbol = &rest[..end];
            if symbol.is_empty() {
                return None;
            }
            (symbol, &rest[end..])
        };
    if !after_symbol.trim_start().starts_with('=') {
        return None;
    }
    Some(symbol.to_owned())
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_owned()
}

fn unquote_symbol(s: &str) -> String {
    s.strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(s)
        .to_owned()
}
