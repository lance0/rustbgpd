//! `.rpol` module resolution (LAN-300, ADR-0103 Decision 8.1 /
//! plan item 5).
//!
//! Modules are a **frontend feature with no IR change**: `import
//! "lib/common.rpol"` declarations are resolved here — against the
//! importing file's directory and the configured policy roots — into
//! one merged compilation unit that the typechecker and lowerer see as
//! a single [`ast::SourceFile`]. After resolution the compiled
//! artifact is indistinguishable from a concatenated single source;
//! only span attribution (each [`Span`] carries its module index)
//! remembers the file boundaries.
//!
//! Resolution rules:
//!
//! - Import paths are **relative** (absolute paths are rejected) and
//!   resolve against the importing file's directory first, then each
//!   configured root in declaration order. The first candidate that
//!   exists wins.
//! - Every resolved file is canonicalized before it is read (the
//!   LAN-218 TOCTOU discipline), and the canonical path must stay
//!   inside one of the roots (the main file's directory is always a
//!   root). Symlinks that resolve inside a root are fine; symlinks or
//!   `..` traversal escaping every root are compile errors.
//! - The import graph is a DAG walked depth-first following
//!   declaration order — resolution order never depends on filesystem
//!   iteration, so identical graphs compile identically (ADR-0103
//!   Decision 5.1). Diamond imports load once; cycles are compile
//!   errors naming the cycle (the `apply`/`fn` DAG precedent).
//! - Budgets: [`MAX_MODULE_DEPTH`] import nesting,
//!   [`MAX_MODULE_FILES`] files per graph, and a caller-supplied
//!   total-source-byte budget ([`DEFAULT_MAX_GRAPH_BYTES`] when no
//!   configuration provides one — the daemon threads
//!   `[policy] rpol_max_graph_bytes` through).
//! - The merge appends definitions dependency-first (post-order), main
//!   file last; all definitions share one flat namespace and duplicate
//!   names across modules are compile errors naming both files (the
//!   typechecker's existing duplicate check over the merged unit).
//!
//! Everything here runs at load/reload time only — evaluation never
//! touches the filesystem (ADR-0103 Decision 7).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::ast;
use super::diag::{
    Diagnostic, DiagnosticCode, Diagnostics, MAX_DIAGNOSTICS, Span, Spanned, extend_capped,
};
use super::parser;

/// Maximum import nesting depth (ADR-0103 Decision 3): the main file
/// is depth 0; an import chain deeper than this is a compile error.
pub const MAX_MODULE_DEPTH: u32 = 8;

/// Default total-source-byte budget for a resolved module graph — the
/// fallback for paths with no configuration (`rbgp policy check`, unit
/// compiles); the daemon passes `[policy] rpol_max_graph_bytes`
/// (which defaults to this value) instead.
///
/// The budget plays two roles at once: it is the anti-runaway guard
/// that stops an unbounded or maliciously recursive graph from being
/// read into memory at load time, and it must comfortably fit the
/// product's canonical IRR-scale route-server workload — a realistic
/// 320-member exchange with log-uniform 1k–40k-entry IRR prefix lists
/// renders to roughly 65 MB of `.rpol` source, so 256 MiB clears that
/// with headroom for larger exchanges while still bounding load-time
/// memory.
pub const DEFAULT_MAX_GRAPH_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of files in a resolved module graph.
pub const MAX_MODULE_FILES: usize = 64;

/// Diagnostics listed by [`LoadError::render_locations`].
const MAX_LOCATION_LINES: usize = 20;

/// One resolved module of a compile: its display path, source text,
/// resolved import edges, and content digest. Index in
/// [`crate::rpol::RpolFile::modules`] = the `file` index spans carry.
#[derive(Debug, Clone)]
pub struct ModuleSource {
    /// Canonical filesystem path (`"<inline>"` for source-only parses).
    pub path: String,
    /// The module's source text.
    pub text: String,
    /// Module indices this module imports, in declaration order.
    pub imports: Vec<u32>,
    /// Lowercase-hex SHA-256 of `text` — the audit-facing content
    /// hash printed by `rbgp policy check --list-deps`.
    pub digest: String,
}

impl ModuleSource {
    pub(super) fn inline(text: &str) -> Self {
        let raw_sha256 = Sha256::digest(text.as_bytes()).into();
        Self {
            path: "<inline>".to_string(),
            text: text.to_string(),
            imports: Vec::new(),
            digest: digest_hex(&raw_sha256),
        }
    }
}

/// Lowercase-hex rendering of a SHA-256 digest.
fn digest_hex(digest: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    hex
}

/// Read one module of at most `budget` bytes. `Ok(None)` means the file
/// is larger than `budget`: the caller reports the graph budget.
fn read_source(
    path: &Path,
    budget: usize,
    protection: &crate::datasets::SourceFileProtection,
) -> std::io::Result<Option<(String, u64, [u8; 32])>> {
    let budget = u64::try_from(budget).unwrap_or(u64::MAX);
    let bytes = match crate::datasets::read_regular_file_bounded_protected(path, budget, protection)
    {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => return Ok(None),
        Err(error) => return Err(error),
    };
    let raw_len = u64::try_from(bytes.len()).expect("source length fits u64");
    let raw_sha256 = Sha256::digest(&bytes).into();
    let text = String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    Ok(Some((text, raw_len, raw_sha256)))
}

/// The diagnostic for a module graph that outgrew `max_graph_bytes`.
fn graph_budget_diagnostic(span: Span, max_graph_bytes: usize) -> Diagnostic {
    Diagnostic::coded(
        DiagnosticCode::Resolve,
        span,
        format!(
            "resolved module graph exceeds {max_graph_bytes} total source bytes \
             (~{} MiB) at this file; if this graph is intended, \
             raise `[policy] rpol_max_graph_bytes` in the daemon \
             config (`rbgp policy check --max-graph-bytes` for the \
             offline checker)",
            max_graph_bytes / (1024 * 1024)
        ),
        "graph source budget exhausted here",
    )
}

/// Why a file-based `.rpol` load failed.
#[derive(Debug)]
pub enum LoadError {
    /// The main file (or a configured root) could not be resolved or
    /// read — there is no source to attribute diagnostics to.
    Io {
        /// The offending path, as given.
        path: String,
        /// Human-readable reason.
        reason: String,
    },
    /// Compilation failed; diagnostics span the resolved module graph.
    Compile {
        /// `(display path, text)` per module index, for rendering.
        sources: Vec<(String, String)>,
        /// Every diagnostic found, across all modules.
        diagnostics: Diagnostics,
    },
}

impl LoadError {
    /// Render the error for humans (ariadne excerpts for compile
    /// errors, a plain line for I/O errors).
    #[must_use]
    pub fn render(&self, color: bool) -> String {
        match self {
            LoadError::Io { path, reason } => format!("{path}: {reason}"),
            LoadError::Compile {
                sources,
                diagnostics,
            } => diagnostics.render_sources(sources, color),
        }
    }

    /// Render the error without any source text: one
    /// `path:line:column: stage` line per diagnostic (at most
    /// 20). Diagnostic messages can quote the
    /// source, so they are left out too. This is the form for callers
    /// that did not supply the file contents themselves.
    #[must_use]
    pub fn render_locations(&self) -> String {
        match self {
            LoadError::Io { path, reason } => format!("{path}: {reason}"),
            LoadError::Compile {
                sources,
                diagnostics,
            } => {
                use std::fmt::Write as _;

                let mut out = String::new();
                for diag in diagnostics.0.iter().take(MAX_LOCATION_LINES) {
                    let span = diag
                        .labels
                        .first()
                        .map_or(Span::new(0..0), |(span, _)| *span);
                    let (path, text) = sources
                        .get(span.file as usize)
                        .map_or(("", ""), |(path, text)| (path.as_str(), text.as_str()));
                    let before = text.get(..span.start).unwrap_or(text);
                    let line = before.matches('\n').count() + 1;
                    let column = before
                        .rsplit('\n')
                        .next()
                        .map_or(0, |tail| tail.chars().count())
                        + 1;
                    let _ = writeln!(out, "{path}:{line}:{column}: {}", diag.code.label());
                }
                if let Some(more) = diagnostics.len().checked_sub(MAX_LOCATION_LINES)
                    && more > 0
                {
                    let _ = writeln!(out, "... and {more} more");
                }
                out
            }
        }
    }

    /// The diagnostics of a compile failure, if that is what this is.
    #[must_use]
    pub fn diagnostics(&self) -> Option<&Diagnostics> {
        match self {
            LoadError::Io { .. } => None,
            LoadError::Compile { diagnostics, .. } => Some(diagnostics),
        }
    }
}

/// A fully resolved (but not yet typechecked) module graph: per-module
/// sources in discovery order (index = span `file`) and the merged
/// compilation unit.
pub(super) struct ResolvedGraph {
    pub(super) modules: Vec<ModuleSource>,
    pub(super) fingerprints: Vec<ModuleFingerprint>,
    pub(super) merged: ast::SourceFile,
}

#[derive(Debug)]
pub(super) struct ModuleFingerprint {
    pub(super) path: PathBuf,
    pub(super) raw_len: u64,
    pub(super) raw_sha256: [u8; 32],
}

/// Resolve `main_path`'s import graph. `roots` are the configured
/// policy roots (the main file's directory is always added);
/// `max_graph_bytes` is the total-source-byte budget for the whole
/// graph ([`DEFAULT_MAX_GRAPH_BYTES`] when no configuration provides
/// one). Returns the resolved graph, or an error for unreadable
/// inputs / resolution and parse diagnostics. Protected paths, opened file
/// identities and config backups are refused before reading source bytes.
pub(super) fn resolve(
    main_path: &Path,
    roots: &[PathBuf],
    max_graph_bytes: usize,
    excluded: &crate::datasets::SourceFileProtection,
) -> Result<ResolvedGraph, LoadError> {
    let main_canon = main_path.canonicalize().map_err(|e| LoadError::Io {
        path: main_path.display().to_string(),
        reason: format!("failed to read: {e}"),
    })?;
    resolve_from(
        main_path,
        main_canon,
        roots,
        Path::canonicalize,
        None,
        max_graph_bytes,
        excluded,
    )
}

/// [`resolve`] for an entry path and roots the caller already canonicalized
/// and checked. Neither is resolved again: re-canonicalizing would follow a
/// symlink swapped into a checked component afterwards, while reading the
/// checked path itself walks it with `O_NOFOLLOW` and refuses such a swap.
///
/// The entry's directory joins the confinement only with `entry_dir_admitted`:
/// an entry admitted as an exact file, not under a directory, leaves it out.
/// A directory outside the confinement is not searched for imports, and an
/// import must sit in a directory under it, not merely equal a root.
pub(super) fn resolve_canonical(
    main_canon: &Path,
    roots: &[PathBuf],
    entry_dir_admitted: bool,
    max_graph_bytes: usize,
    excluded: &crate::datasets::SourceFileProtection,
) -> Result<ResolvedGraph, LoadError> {
    resolve_from(
        main_canon,
        main_canon.to_path_buf(),
        roots,
        |root| Ok(root.to_path_buf()),
        Some(entry_dir_admitted),
        max_graph_bytes,
        excluded,
    )
}

fn resolve_from(
    main_path: &Path,
    main_canon: PathBuf,
    roots: &[PathBuf],
    root_path: impl Fn(&Path) -> std::io::Result<PathBuf>,
    // Whether the entry's directory joins the confinement (`None`: as always).
    entry_dir_admitted: Option<bool>,
    max_graph_bytes: usize,
    excluded: &crate::datasets::SourceFileProtection,
) -> Result<ResolvedGraph, LoadError> {
    let io = |path: &Path, reason: String| LoadError::Io {
        path: path.display().to_string(),
        reason,
    };
    if excluded.protects_path(&main_canon) {
        return Err(io(
            main_path,
            "is not an admissible policy source".to_string(),
        ));
    }
    let main_dir = main_canon
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| io(main_path, "file has no parent directory".to_string()))?;

    // Confinement roots: the main file's directory (unless a confined
    // caller did not admit it) plus every configured root, canonicalized.
    // A configured root that does not exist is a load error — a silently
    // dropped root would quietly change which file an import resolves to.
    let mut search = Vec::with_capacity(roots.len());
    for root in roots {
        search
            .push(root_path(root).map_err(|e| io(root, format!("policy root is unusable: {e}")))?);
    }
    let mut confine = search.clone();
    if entry_dir_admitted != Some(false) {
        confine.insert(0, main_dir);
    }

    let mut resolver = Resolver {
        confine,
        roots: search,
        confined: entry_dir_admitted.is_some(),
        excluded,
        modules: Vec::new(),
        fingerprints: Vec::new(),
        asts: Vec::new(),
        canon: Vec::new(),
        index: HashMap::new(),
        heights: Vec::new(),
        post_order: Vec::new(),
        total_bytes: 0,
        max_graph_bytes,
        diags: Vec::new(),
    };
    let Some((text, raw_len, raw_sha256)) = read_source(&main_canon, max_graph_bytes, excluded)
        .map_err(|e| io(main_path, format!("failed to read: {e}")))?
    else {
        return Err(LoadError::Compile {
            sources: vec![(main_canon.display().to_string(), String::new())],
            diagnostics: Diagnostics(vec![graph_budget_diagnostic(
                Span::in_file(0..0, 0),
                max_graph_bytes,
            )]),
        });
    };
    resolver.visit(main_canon, text, raw_len, raw_sha256, 0);

    let sources: Vec<(String, String)> = resolver
        .modules
        .iter()
        .map(|m| (m.path.clone(), m.text.clone()))
        .collect();
    if !resolver.diags.is_empty() {
        return Err(LoadError::Compile {
            sources,
            diagnostics: Diagnostics(resolver.diags),
        });
    }

    // Merge dependency-first (post-order); the main file — visited
    // first, finished last — lands at the end, so `compile_rpol`'s
    // "zero-parameter policies in source order" reads as imports
    // first, then the main file, deterministically.
    let mut merged = ast::SourceFile::default();
    let mut asts = resolver.asts;
    for &id in &resolver.post_order {
        let module = std::mem::take(&mut asts[id as usize]);
        merged.prefix_sets.extend(module.prefix_sets);
        merged.community_sets.extend(module.community_sets);
        merged.asn_sets.extend(module.asn_sets);
        merged.as_path_sets.extend(module.as_path_sets);
        merged.datasets.extend(module.datasets);
        merged.fns.extend(module.fns);
        merged.policies.extend(module.policies);
        merged.tests.extend(module.tests);
    }
    Ok(ResolvedGraph {
        modules: resolver.modules,
        fingerprints: resolver.fingerprints,
        merged,
    })
}

struct Resolver<'e> {
    /// Canonicalized confinement roots (admitted main dir + configured roots).
    confine: Vec<PathBuf>,
    /// Canonicalized configured roots, in declaration order.
    roots: Vec<PathBuf>,
    /// A confined load neither searches nor admits a directory outside
    /// `confine`; an on-disk load always starts at the importer's directory
    /// and admits a root that is itself the imported file.
    confined: bool,
    /// Source files refused even under a root.
    excluded: &'e crate::datasets::SourceFileProtection,
    /// Per-module metadata, indexed by module (`file`) id.
    modules: Vec<ModuleSource>,
    /// Same-read lossless identities, indexed by module id.
    fingerprints: Vec<ModuleFingerprint>,
    /// Parsed ASTs, same indexing (consumed by the merge).
    asts: Vec<ast::SourceFile>,
    /// Canonical paths, same indexing.
    canon: Vec<PathBuf>,
    /// Canonical path → module id (diamond dedupe + cycle detection).
    index: HashMap<PathBuf, u32>,
    /// Longest path below each completed module; None while on the DFS stack.
    heights: Vec<Option<u32>>,
    /// Dependency-first merge order.
    post_order: Vec<u32>,
    /// Running total of loaded source bytes.
    total_bytes: usize,
    /// Total-source-byte budget for the whole graph.
    max_graph_bytes: usize,
    /// Resolution + parse diagnostics, across all modules.
    diags: Vec<Diagnostic>,
}

impl Resolver<'_> {
    /// Load, parse, and recurse into one module whose canonical path
    /// and text are already in hand. Returns its module id.
    fn visit(
        &mut self,
        canon: PathBuf,
        text: String,
        raw_len: u64,
        raw_sha256: [u8; 32],
        depth: u32,
    ) -> u32 {
        let id = u32::try_from(self.modules.len()).expect("MAX_MODULE_FILES bounds the count");
        let display = canon.display().to_string();
        self.index.insert(canon.clone(), id);
        self.canon.push(canon.clone());
        let text_len = text.len();
        self.total_bytes += text_len;
        let (ast, parse_diags) = parser::parse_module(&text, id);
        extend_capped(&mut self.diags, parse_diags);
        let digest = digest_hex(&raw_sha256);
        self.modules.push(ModuleSource {
            path: display,
            text,
            imports: Vec::new(),
            digest,
        });
        self.fingerprints.push(ModuleFingerprint {
            path: canon,
            raw_len,
            raw_sha256,
        });
        self.asts.push(ast::SourceFile::default());
        self.heights.push(None);
        let mut height = 0;

        // Resolve this module's imports in declaration order.
        let imports = ast.imports.clone();
        let mut edges = Vec::with_capacity(imports.len());
        for import in &imports {
            // At the diagnostic cap the load fails anyway; stop resolving.
            // One resolution records at most one diagnostic of its own.
            if self.diags.len() >= MAX_DIAGNOSTICS {
                break;
            }
            if let Some(dep) = self.resolve_import(id, import, depth) {
                let child = self.heights[dep as usize].expect("resolved dependency is complete");
                height = height.max(1 + child);
                edges.push(dep);
            }
        }
        self.modules[id as usize].imports = edges;
        self.asts[id as usize] = ast;
        self.heights[id as usize] = Some(height);
        self.post_order.push(id);
        id
    }

    fn depth_error(&mut self, import: &Spanned<String>) {
        self.diags.push(Diagnostic::coded(
            DiagnosticCode::Resolve,
            import.span,
            format!("imports nest more than {MAX_MODULE_DEPTH} deep"),
            "this import exceeds the module depth budget",
        ));
    }

    /// Resolve one `import "path"` declaration of module `importer` at
    /// nesting `depth`. Returns the imported module's id, or `None`
    /// with a diagnostic recorded.
    #[expect(
        clippy::too_many_lines,
        reason = "one bounded import walk keeps path checks and their stage-tagged diagnostics together"
    )]
    fn resolve_import(
        &mut self,
        importer: u32,
        import: &Spanned<String>,
        depth: u32,
    ) -> Option<u32> {
        let rel = Path::new(&import.node);
        if rel.is_absolute() {
            self.diags.push(
                Diagnostic::coded(
                    DiagnosticCode::Resolve,
                    import.span,
                    format!("import path {:?} is absolute", import.node),
                    "imports must be relative paths",
                )
                .with_note(
                    "imports resolve against the importing file's directory and the configured \
                 policy roots",
                ),
            );
            return None;
        }
        if depth >= MAX_MODULE_DEPTH {
            self.depth_error(import);
            return None;
        }

        // Candidate order: the importing file's directory, then each
        // configured root — declaration order, never filesystem order.
        let importer_dir = self.canon[importer as usize]
            .parent()
            .map(Path::to_path_buf)
            .expect("canonicalized module paths have parents");
        let admitted = |path: &Path| self.confine.iter().any(|root| path.starts_with(root));
        // A confined load does not look in a directory it would not admit,
        // so a failed import says nothing about what that directory holds.
        let mut candidates = Vec::with_capacity(self.roots.len() + 1);
        if !self.confined || admitted(&importer_dir) {
            candidates.push(importer_dir);
        }
        candidates.extend(self.roots.iter().cloned());
        let mut outside = None;
        let mut resolved = None;
        for dir in &candidates {
            let Ok(canon) = dir.join(rel).canonicalize() else {
                continue;
            };
            // An excluded file reads exactly like one outside the roots.
            let inside = if self.confined {
                canon.parent().is_some_and(admitted) && !self.excluded.protects_path(&canon)
            } else {
                admitted(&canon)
            };
            if inside {
                resolved = Some(canon);
                break;
            }
            if !self.confined {
                outside = Some(canon);
                break;
            }
            outside.get_or_insert(canon);
        }
        let Some(canon) = resolved else {
            if let Some(outside) = outside {
                self.diags.push(
                    Diagnostic::coded(
                        DiagnosticCode::Resolve,
                        import.span,
                        format!(
                            "import {:?} escapes the configured policy roots",
                            import.node
                        ),
                        format!("resolves to {}", outside.display()),
                    )
                    .with_note(
                        "imports (including symlink targets) must stay under the main file's \
                         directory or a configured policy root",
                    ),
                );
            } else {
                self.diags.push(Diagnostic::coded(
                    DiagnosticCode::Resolve,
                    import.span,
                    format!("cannot resolve import {:?}", import.node),
                    "not found relative to this file or any configured policy root",
                ));
            }
            return None;
        };
        if self.excluded.protects_path(&canon) {
            self.diags.push(
                Diagnostic::coded(
                    DiagnosticCode::Resolve,
                    import.span,
                    format!(
                        "import {:?} escapes the configured policy roots",
                        import.node
                    ),
                    format!("resolves to {}", canon.display()),
                )
                .with_note(
                    "imports (including symlink targets) must stay under the main file's \
                     directory or a configured policy root",
                ),
            );
            return None;
        }

        if let Some(&existing) = self.index.get(&canon) {
            let Some(height) = self.heights[existing as usize] else {
                // Name the cycle like the `fn` / `apply` DAG errors.
                let start = existing as usize;
                let mut names: Vec<String> = self
                    .modules
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| self.heights[*i].is_none() && *i >= start)
                    .map(|(_, m)| m.path.clone())
                    .collect();
                names.push(self.modules[existing as usize].path.clone());
                self.diags.push(Diagnostic::coded(
                    DiagnosticCode::Resolve,
                    import.span,
                    format!("import cycle: {}", names.join(" -> ")),
                    "this import closes the cycle",
                ));
                return None;
            };
            if depth + 1 + height > MAX_MODULE_DEPTH {
                self.depth_error(import);
                return None;
            }
            return Some(existing);
        }

        if self.modules.len() >= MAX_MODULE_FILES {
            self.diags.push(Diagnostic::coded(
                DiagnosticCode::Resolve,
                import.span,
                format!("module graph has more than {MAX_MODULE_FILES} files"),
                "file-count budget exhausted at this import",
            ));
            return None;
        }
        let remaining = self.max_graph_bytes.saturating_sub(self.total_bytes);
        let (text, raw_len, raw_sha256) = match read_source(&canon, remaining, self.excluded) {
            Ok(Some(source)) => source,
            Ok(None) => {
                self.diags
                    .push(graph_budget_diagnostic(import.span, self.max_graph_bytes));
                return None;
            }
            Err(e) => {
                self.diags.push(Diagnostic::coded(
                    DiagnosticCode::Resolve,
                    import.span,
                    format!("cannot read import {:?}: {e}", import.node),
                    "failed to read this import",
                ));
                return None;
            }
        };
        Some(self.visit(canon, text, raw_len, raw_sha256, depth + 1))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::super::RpolFile;
    use super::*;
    use crate::sets::SetStore;

    fn write(dir: &Path, rel: &str, text: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, text).expect("write");
    }

    fn load(dir: &Path, main: &str) -> Result<RpolFile, LoadError> {
        RpolFile::load(&dir.join(main), &[], DEFAULT_MAX_GRAPH_BYTES)
    }

    /// The rendered compile error of a load expected to fail.
    fn load_err(dir: &Path, main: &str) -> String {
        match load(dir, main) {
            Ok(_) => panic!("load unexpectedly succeeded"),
            Err(err) => err.render(false),
        }
    }

    const BOGONS: &str = "prefix-set bogons { 10.0.0.0/8 le 32, 192.168.0.0/16 le 32 }";

    /// The diagnostic cap covers the whole graph: parse errors from every
    /// module and failed imports together stop at it.
    #[test]
    fn module_graph_diagnostics_share_one_cap() {
        use crate::rpol::diag::MAX_DIAGNOSTICS;

        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "lib.rpol", &"policy\n".repeat(200));
        write(
            dir.path(),
            "main.rpol",
            &format!(
                "import \"lib.rpol\"\n{}{}",
                "import \"missing.rpol\"\n".repeat(200),
                "policy\n".repeat(200)
            ),
        );
        let Err(err) = load(dir.path(), "main.rpol") else {
            panic!("load unexpectedly succeeded");
        };
        let diagnostics = err.diagnostics().expect("compile error");
        assert_eq!(diagnostics.len(), MAX_DIAGNOSTICS);
    }

    #[test]
    fn import_resolves_relative_to_the_importing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Nested: main -> lib/sets.rpol -> deep/asns.rpol (relative to lib/).
        write(
            dir.path(),
            "lib/deep/asns.rpol",
            "asn-set transit { 65010, 65020 }",
        );
        write(
            dir.path(),
            "lib/sets.rpol",
            &format!("import \"deep/asns.rpol\"\n{BOGONS}"),
        );
        write(
            dir.path(),
            "main.rpol",
            "import \"lib/sets.rpol\"\n\
             policy edge-in {\n\
               term bogon { if route.prefix in bogons { reject } }\n\
               term transit { if route.origin-as in transit { set local-pref 50; accept } }\n\
               term rest { accept }\n\
             }",
        );
        let file = load(dir.path(), "main.rpol").expect("clean load");
        assert_eq!(file.modules().len(), 3, "main + 2 modules");
        // Module 0 is the main file; discovery order follows declarations.
        assert!(file.modules()[0].path.ends_with("main.rpol"));
        assert!(file.modules()[1].path.ends_with("sets.rpol"));
        assert!(file.modules()[2].path.ends_with("asns.rpol"));
        assert_eq!(file.modules()[0].imports, vec![1]);
        assert_eq!(file.modules()[1].imports, vec![2]);
        let mut store = SetStore::new();
        assert!(file.compile_policy("edge-in", &[], &mut store).is_ok());
    }

    /// A confined entry whose directory is not admitted: its imports skip
    /// that directory, so a name that also exists under a root resolves
    /// there, and one that exists only beside the entry reads as missing.
    #[test]
    fn confined_import_skips_an_unadmitted_entry_directory() {
        let (entry_dir, root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let entry_dir = entry_dir.path().canonicalize().unwrap();
        let root = root.path().canonicalize().unwrap();
        write(
            &entry_dir,
            "bogons.rpol",
            "prefix-set beside { 10.0.0.0/8 le 32 }",
        );
        write(&entry_dir, "only-beside.rpol", BOGONS);
        write(&root, "bogons.rpol", BOGONS);
        let load = |import: &str, entry_dir_admitted| {
            write(&entry_dir, "main.rpol", &format!("import {import:?}\n"));
            RpolFile::load_canonical(
                &entry_dir.join("main.rpol"),
                std::slice::from_ref(&root),
                entry_dir_admitted,
                DEFAULT_MAX_GRAPH_BYTES,
                &crate::datasets::SourceFileProtection::default().confined(),
            )
        };
        let file = load("bogons.rpol", false).expect("the root's copy resolves");
        assert_eq!(
            file.modules()[1].path,
            root.join("bogons.rpol").display().to_string()
        );
        let error = match load("only-beside.rpol", false) {
            Ok(_) => panic!("the unadmitted directory was searched"),
            Err(error) => error.render(false),
        };
        assert!(error.contains("cannot resolve import"), "{error}");
        // An admitted entry directory is still searched first.
        let file = load("bogons.rpol", true).expect("the entry directory resolves");
        assert_eq!(
            file.modules()[1].path,
            entry_dir.join("bogons.rpol").display().to_string()
        );
    }

    #[test]
    fn import_resolves_via_a_configured_root() {
        let main_dir = tempfile::tempdir().expect("tempdir");
        let lib_dir = tempfile::tempdir().expect("tempdir");
        write(lib_dir.path(), "common/bogons.rpol", BOGONS);
        write(
            main_dir.path(),
            "main.rpol",
            "import \"common/bogons.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        // Without the root the import cannot resolve …
        let err = load_err(main_dir.path(), "main.rpol");
        assert!(err.contains("cannot resolve import"), "{err}");
        // … with it, it does.
        let file = RpolFile::load(
            &main_dir.path().join("main.rpol"),
            &[lib_dir.path().to_path_buf()],
            DEFAULT_MAX_GRAPH_BYTES,
        )
        .expect("clean load with root");
        assert_eq!(file.modules().len(), 2);
    }

    #[test]
    fn traversal_above_every_root_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "outside.rpol", BOGONS);
        write(
            dir.path(),
            "nested/main.rpol",
            "import \"../outside.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let err = load_err(dir.path(), "nested/main.rpol");
        assert!(err.contains("escapes the configured policy roots"), "{err}");
        // The same file is fine when its directory IS a root.
        let file = RpolFile::load(
            &dir.path().join("nested/main.rpol"),
            &[dir.path().to_path_buf()],
            DEFAULT_MAX_GRAPH_BYTES,
        )
        .expect("clean load once the parent is a root");
        assert_eq!(file.modules().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_a_root_is_fine_and_dedupes_with_its_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "real.rpol", BOGONS);
        std::os::unix::fs::symlink(dir.path().join("real.rpol"), dir.path().join("link.rpol"))
            .expect("symlink");
        // Diamond through a symlink: both spellings canonicalize to the
        // same module — loaded once, no duplicate-set diagnostics.
        write(
            dir.path(),
            "main.rpol",
            "import \"link.rpol\"\nimport \"real.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let file = load(dir.path(), "main.rpol").expect("clean load");
        assert_eq!(file.modules().len(), 2, "symlink and target are one module");
    }

    #[cfg(unix)]
    #[test]
    fn confined_import_uses_an_admitted_root_copy_when_the_first_hit_escapes() {
        let outside = tempfile::tempdir().expect("tempdir");
        write(outside.path(), "lib.rpol", BOGONS);
        let dir = tempfile::tempdir().expect("tempdir");
        let main_dir = dir.path().canonicalize().expect("canonical tempdir");
        let shared = main_dir.join("shared");
        write(&shared, "lib.rpol", BOGONS);
        std::os::unix::fs::symlink(outside.path().join("lib.rpol"), main_dir.join("lib.rpol"))
            .expect("symlink");
        write(
            &main_dir,
            "main.rpol",
            "import \"lib.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let main = main_dir.join("main.rpol");
        let on_disk = RpolFile::load(
            &main,
            std::slice::from_ref(&shared),
            DEFAULT_MAX_GRAPH_BYTES,
        );
        assert!(
            on_disk.is_err(),
            "an on-disk load still refuses an escaping first hit"
        );
        let file = RpolFile::load_canonical(
            &main,
            std::slice::from_ref(&shared),
            true,
            DEFAULT_MAX_GRAPH_BYTES,
            &crate::datasets::SourceFileProtection::default().confined(),
        )
        .expect("the confined loader accepts the admitted root copy");
        assert_eq!(file.modules().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn confined_import_skips_protected_first_hit_for_a_later_root_copy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let main_dir = dir.path().canonicalize().expect("canonical tempdir");
        let shared = main_dir.join("shared");
        write(&shared, "lib.rpol", BOGONS);
        let main = main_dir.join("main.rpol");
        let main_text = "import \"lib.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }";
        let protection_for = |protected: &Path| {
            crate::datasets::SourceFileProtection::new(vec![protected.to_path_buf()], None)
                .confined()
        };
        let outside = tempfile::tempdir().expect("tempdir");
        write(outside.path(), "real.rpol", BOGONS);
        write(&main_dir, "main.rpol", main_text);
        for variant in ["missing", "outside", "protected"] {
            let _ = std::fs::remove_file(main_dir.join("lib.rpol"));
            let protected = if variant == "protected" {
                write(&main_dir, "lib.rpol", BOGONS);
                main_dir.join("lib.rpol")
            } else if variant == "outside" {
                std::os::unix::fs::symlink(
                    outside.path().join("real.rpol"),
                    main_dir.join("lib.rpol"),
                )
                .expect("symlink");
                main_dir.join("not-protected")
            } else {
                main_dir.join("not-protected")
            };
            let file = RpolFile::load_canonical(
                &main,
                std::slice::from_ref(&shared),
                true,
                DEFAULT_MAX_GRAPH_BYTES,
                &protection_for(&protected),
            )
            .expect("missing, outside and protected first hits resolve from the later root");
            assert_eq!(file.modules().len(), 2, "{variant}");
        }
        // An outside first hit and a protected first hit behave alike without
        // a later copy: both escape, neither reads as missing.
        let _ = std::fs::remove_file(shared.join("lib.rpol"));
        let _ = std::fs::remove_file(main_dir.join("lib.rpol"));
        std::os::unix::fs::symlink(outside.path().join("real.rpol"), main_dir.join("lib.rpol"))
            .expect("symlink");
        let outside_err = RpolFile::load_canonical(
            &main,
            std::slice::from_ref(&shared),
            true,
            DEFAULT_MAX_GRAPH_BYTES,
            &protection_for(&main_dir.join("not-protected")),
        )
        .expect_err("an outside first hit escapes");
        let _ = std::fs::remove_file(main_dir.join("lib.rpol"));
        write(&main_dir, "lib.rpol", BOGONS);
        let protected_err = RpolFile::load_canonical(
            &main,
            std::slice::from_ref(&shared),
            true,
            DEFAULT_MAX_GRAPH_BYTES,
            &protection_for(&main_dir.join("lib.rpol")),
        )
        .expect_err("a protected first hit escapes");
        let _ = std::fs::remove_file(shared.join("lib.rpol"));
        let outside_text = outside_err.render(false);
        let protected_text = protected_err.render(false);
        assert!(outside_text.contains("escapes the configured policy roots"));
        assert!(protected_text.contains("escapes the configured policy roots"));
        assert!(!outside_text.contains("cannot resolve import"));
        assert!(!protected_text.contains("cannot resolve import"));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escaping_every_root_is_rejected() {
        let outside = tempfile::tempdir().expect("tempdir");
        write(outside.path(), "real.rpol", BOGONS);
        let dir = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink(
            outside.path().join("real.rpol"),
            dir.path().join("link.rpol"),
        )
        .expect("symlink");
        write(
            dir.path(),
            "main.rpol",
            "import \"link.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let err = load_err(dir.path(), "main.rpol");
        assert!(err.contains("escapes the configured policy roots"), "{err}");
    }

    #[test]
    fn absolute_import_paths_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "lib.rpol", BOGONS);
        write(
            dir.path(),
            "main.rpol",
            &format!(
                "import {:?}\npolicy p {{ term t {{ if route.prefix in bogons {{ reject }} }} }}",
                dir.path().join("lib.rpol").display().to_string()
            ),
        );
        let err = load_err(dir.path(), "main.rpol");
        assert!(err.contains("is absolute"), "{err}");
    }

    #[test]
    fn a_missing_import_names_the_declaration() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "main.rpol", "import \"nope.rpol\"");
        let err = load_err(dir.path(), "main.rpol");
        assert!(err.contains("cannot resolve import \"nope.rpol\""), "{err}");
        assert!(err.contains("main.rpol"), "names the importing file: {err}");
    }

    #[test]
    fn an_import_cycle_is_named() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "a.rpol", "import \"b.rpol\"");
        write(dir.path(), "b.rpol", "import \"a.rpol\"");
        let err = load_err(dir.path(), "a.rpol");
        assert!(err.contains("import cycle"), "{err}");
        assert!(err.contains("a.rpol") && err.contains("b.rpol"), "{err}");
    }

    #[test]
    fn diamond_imports_load_the_shared_module_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "d.rpol", BOGONS);
        write(
            dir.path(),
            "b.rpol",
            "import \"d.rpol\"\npolicy from-b { term t { if route.prefix in bogons { reject } } }",
        );
        write(
            dir.path(),
            "c.rpol",
            "import \"d.rpol\"\npolicy from-c { term t { if route.prefix in bogons { reject } } }",
        );
        write(
            dir.path(),
            "main.rpol",
            "import \"b.rpol\"\nimport \"c.rpol\"",
        );
        let file = load(dir.path(), "main.rpol").expect("diamond loads");
        assert_eq!(file.modules().len(), 4, "d.rpol loads once");
        let mut store = SetStore::new();
        assert!(file.compile_policy("from-b", &[], &mut store).is_ok());
        assert!(file.compile_policy("from-c", &[], &mut store).is_ok());
    }

    #[test]
    fn duplicate_names_across_modules_error_naming_both_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "a.rpol", "policy dup { term t { accept } }");
        write(dir.path(), "b.rpol", "policy dup { term t { reject } }");
        write(
            dir.path(),
            "main.rpol",
            "import \"a.rpol\"\nimport \"b.rpol\"",
        );
        let err = load_err(dir.path(), "main.rpol");
        assert!(err.contains("duplicate policy `dup`"), "{err}");
        assert!(
            err.contains("a.rpol") && err.contains("b.rpol"),
            "both defining files are named: {err}"
        );
    }

    #[test]
    fn resolution_order_is_declaration_driven_and_compiled_identity_is_stable() {
        // The same definitions reached through differently-ordered
        // imports compile to structurally equal chains (ADR-0103
        // Decision 5.1: deterministic module-resolution order).
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "b.rpol", BOGONS);
        write(dir.path(), "c.rpol", "asn-set transit { 65010, 65020 }");
        let policy = "policy edge-in {\n\
             term bogon { if route.prefix in bogons { reject } }\n\
             term transit { if route.origin-as in transit { set local-pref 50; accept } }\n\
           }";
        write(
            dir.path(),
            "one.rpol",
            &format!("import \"b.rpol\"\nimport \"c.rpol\"\n{policy}"),
        );
        write(
            dir.path(),
            "two.rpol",
            &format!("import \"c.rpol\"\nimport \"b.rpol\"\n{policy}"),
        );
        let one = load(dir.path(), "one.rpol").expect("one loads");
        let two = load(dir.path(), "two.rpol").expect("two loads");
        let mut store_one = SetStore::new();
        let mut store_two = SetStore::new();
        let chain_one = one
            .compile_policy("edge-in", &[], &mut store_one)
            .expect("compiles");
        let chain_two = two
            .compile_policy("edge-in", &[], &mut store_two)
            .expect("compiles");
        assert_eq!(
            chain_one, chain_two,
            "import declaration order must not change the compiled identity"
        );
    }

    #[test]
    fn import_depth_includes_the_tail_of_a_shared_dependency() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "leaf.rpol", BOGONS);
        write(root, "shared.rpol", "import \"leaf.rpol\"");
        write(root, "m7.rpol", "import \"shared.rpol\"");
        for level in 1..7 {
            write(
                root,
                &format!("m{level}.rpol"),
                &format!("import \"m{}.rpol\"", level + 1),
            );
        }
        for (first, second) in [
            ("shared", "m2"),
            ("m2", "shared"),
            ("shared", "m1"),
            ("m1", "shared"),
        ] {
            write(
                root,
                "main.rpol",
                &format!("import \"{first}.rpol\"\nimport \"{second}.rpol\""),
            );
            if [first, second].contains(&"m2") {
                assert_eq!(
                    load(root, "main.rpol")
                        .expect("eight edges")
                        .modules()
                        .len(),
                    9
                );
            } else {
                let err = load_err(root, "main.rpol");
                assert!(err.contains("nest more than 8 deep"), "{err}");
            }
        }
    }

    #[test]
    fn import_depth_eight_is_fine_and_nine_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Chain main(depth 0) -> m1 -> … -> m8 (depth 8): allowed.
        write(dir.path(), "m8.rpol", BOGONS);
        for level in (1..8).rev() {
            write(
                dir.path(),
                &format!("m{level}.rpol"),
                &format!("import \"m{}.rpol\"", level + 1),
            );
        }
        write(dir.path(), "main.rpol", "import \"m1.rpol\"");
        let path = dir.path().to_path_buf();
        let modules = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let file = RpolFile::load(&path.join("main.rpol"), &[], DEFAULT_MAX_GRAPH_BYTES)
                    .expect("depth 8 loads on the 2 MiB stack");
                file.modules().len()
            })
            .expect("spawn")
            .join()
            .expect("depth-8 import graph crashed the 2 MiB stack");
        assert_eq!(modules, 9);

        // One more level: m8 imports m9 — the edge at depth 8 exceeds
        // the budget.
        write(dir.path(), "m9.rpol", BOGONS);
        write(dir.path(), "m8.rpol", "import \"m9.rpol\"");
        let err = load_err(dir.path(), "main.rpol");
        assert!(
            err.contains(&format!("nest more than {MAX_MODULE_DEPTH} deep")),
            "{err}"
        );
    }

    /// Rendered compile error of a load with an explicit budget,
    /// expected to fail.
    fn load_err_with_budget(dir: &Path, main: &str, budget: usize) -> String {
        match RpolFile::load(&dir.join(main), &[], budget) {
            Ok(_) => panic!("load unexpectedly succeeded"),
            Err(err) => err.render(false),
        }
    }

    #[test]
    fn render_locations_names_positions_without_source_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "lib.rpol",
            "prefix-set p { 10.0.0.0/8 }\nSECRET-IN-IMPORT !\n",
        );
        write(
            dir.path(),
            "main.rpol",
            "import \"lib.rpol\"\npolicy q {\n  SECRET-IN-MAIN !\n}\n",
        );
        let err = load(dir.path(), "main.rpol").expect_err("parse errors");
        let rendered = err.render_locations();
        assert!(!rendered.contains("SECRET"), "{rendered}");
        assert!(rendered.contains("lib.rpol:2:1: parse-error"), "{rendered}");
        assert!(
            rendered.contains("main.rpol:3:3: parse-error"),
            "{rendered}"
        );
    }

    #[test]
    fn a_single_file_over_the_budget_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let big = format!("# padding\n{}", "#".repeat(4096));
        write(dir.path(), "main.rpol", &big);
        let err = load_err_with_budget(dir.path(), "main.rpol", 4096);
        assert!(err.contains("exceeds 4096 total source bytes"), "{err}");
        // The same file loads once the budget covers it.
        RpolFile::load(&dir.path().join("main.rpol"), &[], big.len())
            .expect("loads within the budget");
    }

    #[test]
    fn an_oversized_graph_is_rejected() {
        use std::fmt::Write;

        let dir = tempfile::tempdir().expect("tempdir");
        // Nine 1 KiB modules against an 8 KiB budget: no single file
        // exceeds it, the resolved graph does.
        let filler = format!("# leaf\n{}", "#".repeat(1024 - 7));
        assert_eq!(filler.len(), 1024);
        let mut main = String::new();
        for index in 0..9 {
            write(dir.path(), &format!("leaf{index}.rpol"), &filler);
            let _ = writeln!(main, "import \"leaf{index}.rpol\"");
        }
        write(dir.path(), "main.rpol", &main);
        let err = load_err_with_budget(dir.path(), "main.rpol", 8 * 1024);
        assert!(err.contains("total source bytes"), "{err}");
    }

    #[test]
    fn the_file_count_budget_is_enforced() {
        use std::fmt::Write;

        let dir = tempfile::tempdir().expect("tempdir");

        let mut main = String::new();
        for index in 0..MAX_MODULE_FILES {
            write(dir.path(), &format!("leaf{index}.rpol"), "# empty\n");
            let _ = writeln!(main, "import \"leaf{index}.rpol\"");
        }
        write(dir.path(), "main.rpol", &main);
        let err = load_err(dir.path(), "main.rpol");
        assert!(
            err.contains(&format!("more than {MAX_MODULE_FILES} files")),
            "{err}"
        );
    }

    #[test]
    fn diagnostics_attribute_spans_to_the_defining_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "lib.rpol",
            "policy broken { term t { if route.zzz == 1 { accept } } }",
        );
        write(dir.path(), "main.rpol", "import \"lib.rpol\"");
        let err = load_err(dir.path(), "main.rpol");
        assert!(err.contains("lib.rpol"), "names the imported file: {err}");
        assert!(
            err.contains("route.zzz") || err.contains("zzz"),
            "excerpts the offending source: {err}"
        );
    }

    #[test]
    fn tests_in_the_main_file_exercise_imported_policies_and_fns() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            "lib.rpol",
            &format!(
                "{BOGONS}\n\
                 fn floor(value: u32, minimum: u32) -> u32 {{ max(value, minimum) }}\n\
                 policy hygiene {{ term bogon {{ if route.prefix in bogons {{ reject }} }} }}"
            ),
        );
        write(
            dir.path(),
            "main.rpol",
            "import \"lib.rpol\"\n\
             policy edge-in {\n\
               term guard { if !apply(hygiene) { reject } }\n\
               term pad { set local-pref floor(10, 100); accept }\n\
             }\n\
             test rejects-bogons {\n\
                 route { prefix 10.1.0.0/24 }\n\
                 expect edge-in == reject\n\
             }\n\
             test floors-local-pref {\n\
                 route { prefix 198.51.100.0/24 }\n\
                 expect edge-in == accept with local-pref 100\n\
             }",
        );
        let file = load(dir.path(), "main.rpol").expect("clean load");
        let report = file.run_tests();
        assert_eq!(report.total, 2, "both tests ran");
        assert!(
            report.all_passed(),
            "cross-module tests pass: {:?}",
            report.failures
        );
    }

    #[test]
    fn inline_sources_reject_imports_with_a_pointer_to_file_loading() {
        let report = super::super::check_rpol("import \"lib.rpol\"");
        assert_eq!(report.diagnostics.len(), 1);
        assert!(
            report.diagnostics.0[0]
                .message
                .contains("not available for inline sources"),
            "{}",
            report.diagnostics.0[0].message
        );
        assert!(super::super::RpolFile::parse("import \"lib.rpol\"").is_err());
    }

    #[test]
    fn policy_set_equality_follows_the_resolved_module_graph() {
        use std::collections::HashMap;
        use std::sync::Arc;

        use super::super::{RpolPolicyEntry, RpolPolicySet};

        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "leaf.rpol", BOGONS);
        write(
            dir.path(),
            "main.rpol",
            "import \"leaf.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let set_for = |dir: &Path| -> RpolPolicySet {
            let file = Arc::new(load(dir, "main.rpol").expect("loads"));
            let mut policies = HashMap::new();
            policies.insert(
                "p".to_string(),
                RpolPolicyEntry {
                    file,
                    params: 0,
                    path: "main.rpol".to_string(),
                },
            );
            RpolPolicySet { policies }
        };
        let before = set_for(dir.path());
        // Untouched graph: content-equal — the #775 skip's input reads
        // an rpol-only reload with no edits as a no-op.
        assert_eq!(before, set_for(dir.path()));
        // A leaf-module edit makes every dependent unit read as
        // changed, even though the registered main file is untouched.
        write(
            dir.path(),
            "leaf.rpol",
            "prefix-set bogons { 10.0.0.0/8 le 32 }",
        );
        assert_ne!(before, set_for(dir.path()));
    }

    #[test]
    fn resolved_content_identity_tracks_leaf_edits_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "leaf.rpol", BOGONS);
        write(
            dir.path(),
            "main.rpol",
            "import \"leaf.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let before = load(dir.path(), "main.rpol").expect("loads");
        // Untouched graph: content-equal (the #775 skip's precondition).
        let unchanged = load(dir.path(), "main.rpol").expect("loads");
        assert!(before.content_eq(&unchanged));

        // A leaf edit flips the identity even though the main file is
        // byte-identical.
        write(
            dir.path(),
            "leaf.rpol",
            "prefix-set bogons { 10.0.0.0/8 le 32 }",
        );
        let after = load(dir.path(), "main.rpol").expect("loads");
        assert!(!before.content_eq(&after), "leaf edits read as changes");
        assert_ne!(
            before.modules()[1].digest,
            after.modules()[1].digest,
            "the leaf digest moved"
        );
        assert_eq!(
            before.modules()[0].digest,
            after.modules()[0].digest,
            "the main digest did not"
        );
    }

    #[test]
    fn invalid_utf8_policy_sources_are_io_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("main.rpol"), [0xff, 0xfe, 0xfd]).expect("write");
        let err = load(dir.path(), "main.rpol").expect_err("invalid UTF-8 is rejected");
        assert!(matches!(&err, LoadError::Io { .. }), "{err:?}");
        assert!(err.diagnostics().is_none());
        let rendered = err.render(false);
        assert!(rendered.contains("failed to read"), "{rendered}");
        assert_eq!(err.render_locations(), rendered);

        write(dir.path(), "main.rpol", "import \"bad.rpol\"\n");
        fs::write(dir.path().join("bad.rpol"), [0xff]).expect("write");
        let Err(err) = load(dir.path(), "main.rpol") else {
            panic!("invalid UTF-8 import unexpectedly loaded");
        };
        let diagnostics = err.diagnostics().expect("compile diagnostics");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics.0[0].code, DiagnosticCode::Resolve);
        assert!(
            diagnostics.0[0]
                .message
                .contains("cannot read import \"bad.rpol\""),
            "{:?}",
            diagnostics.0[0]
        );
        assert!(
            diagnostics.0[0].labels[0].1.contains("failed to read"),
            "{:?}",
            diagnostics.0[0]
        );
    }

    #[test]
    fn excluded_import_reads_as_escaping_the_policy_roots() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "secret.rpol", BOGONS);
        write(
            dir.path(),
            "main.rpol",
            "import \"secret.rpol\"\n\
             policy p { term t { if route.prefix in bogons { reject } } }",
        );
        let secret = dir
            .path()
            .join("secret.rpol")
            .canonicalize()
            .expect("canonical");
        let err = RpolFile::load_excluding(
            &dir.path().join("main.rpol"),
            &[],
            DEFAULT_MAX_GRAPH_BYTES,
            std::slice::from_ref(&secret),
        )
        .expect_err("protected import refused");
        let diagnostics = err.diagnostics().expect("compile diagnostics");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics.0[0].code, DiagnosticCode::Resolve);
        assert_eq!(
            diagnostics.0[0].message,
            "import \"secret.rpol\" escapes the configured policy roots"
        );
        assert!(
            diagnostics.0[0].labels[0].1.contains("resolves to"),
            "{:?}",
            diagnostics.0[0]
        );
        assert!(
            diagnostics.0[0]
                .notes
                .iter()
                .any(|note| note.contains("must stay under")),
            "{:?}",
            diagnostics.0[0]
        );
    }

    #[test]
    fn excluded_main_source_is_refused_without_reading_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "main.rpol", "policy p { term t { accept } }");
        let main = dir
            .path()
            .join("main.rpol")
            .canonicalize()
            .expect("canonical");
        let error = RpolFile::load_excluding(
            &main,
            &[dir.path().to_path_buf()],
            DEFAULT_MAX_GRAPH_BYTES,
            std::slice::from_ref(&main),
        )
        .expect_err("protected main source must be refused");
        let LoadError::Io { reason, .. } = error else {
            panic!("expected an I/O refusal, got {error:?}");
        };
        assert_eq!(reason, "is not an admissible policy source");
    }
}
