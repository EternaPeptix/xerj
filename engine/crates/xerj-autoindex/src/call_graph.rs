//! `xerj graph` — AST call-graph & reachability slicing over an autoindexed codebase.
//!
//! Queries the per-file `calls` + `cg_callers`/`cg_callees`/`cg_fn_ptrs` index
//! fields emitted by [`crate::extract::callgraph`] during `xerj autoindex`.
//!
//! Supported modes:
//! - `callers <symbol>` — direct callers (plus `fn_ptr` references when indirect edges are enabled)
//! - `callees <symbol>` — direct callees (plus verified `fn_ptr` targets when enabled)
//! - `reachable <symbol>` (alias `slice`) — transitive forward BFS + bounded file slice (`--files`)
//! - `impact <symbol>` — transitive reverse BFS from a sink to candidate entry points + file slice
//!
//! Query builders, hit parsing, and formatting are pure so `xerj-mcp`'s async
//! `xerj_call_graph` tool and this crate's blocking CLI share one exact contract.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::esclient::Es;

/// Default traversal depth for `reachable` / `impact`.
pub const DEFAULT_DEPTH: usize = 6;
/// Hard ceiling on BFS traversal depth.
pub const MAX_DEPTH: usize = 20;
/// Default visited-symbol ceiling for BFS slicing.
pub const DEFAULT_MAX_NODES: usize = 250;
/// Hard ceiling on visited symbols per query.
pub const MAX_NODES_CAP: usize = 2_000;
/// Batch size for ES `terms` queries during frontier expansion.
pub const TERMS_BATCH: usize = 128;
/// Maximum file hits fetched per BFS frontier batch.
pub const PAGE_SIZE: usize = 500;
/// Callable symbol kinds accepted when verifying synthetic `fn_ptr` targets.
pub const CALLABLE_KINDS: &[&str] = &[
    "function",
    "method",
    "constructor",
    "macro",
    "subroutine",
    "proc",
];

const USAGE: &str = "\
xerj graph — AST call-graph & entry-point slicing over autoindexed source code

USAGE:
    xerj graph <MODE> [OPTIONS] <symbol>

MODES:
    reachable <symbol>   Transitive forward call graph + file slice from an entry point (alias: slice)
    impact    <symbol>   Transitive reverse call graph from a sink to candidate entry points
    callers   <symbol>   Direct callers of <symbol> (1 hop inward)
    callees   <symbol>   Direct callees of <symbol> (1 hop outward)

OPTIONS:
    --files             Print only the sorted unique file paths in the slice (one per line)
    --depth <N>         Maximum traversal depth for reachable/impact (1..=20, default 6)
    --max-nodes <N>     Maximum symbols visited (1..=2000, default 250)
    --no-indirect       Exclude synthetic function-pointer / callback edges (direct calls only)
    --prefix <P>        Autoindex prefix to query (default \"ax\")
    --index <PATTERN>   Explicit index name or pattern instead of --prefix
    --url <U>           Node endpoint (default $XERJ_URL or http://localhost:9200)
    --api-key <K>       Authorization key (default $XERJ_API_KEY)
    --json              Output structured JSON

EXAMPLES:
    xerj graph reachable nego_recv --files
    xerj graph impact Stream_Write --depth 8 --files
    xerj graph callers nego_send_negotiation_request --prefix freerdp
    xerj graph callees nego_recv --no-indirect --json
";

/// Call-graph query mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphMode {
    Callers,
    Callees,
    Reachable,
    Impact,
}

impl GraphMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "callers" => Ok(Self::Callers),
            "callees" => Ok(Self::Callees),
            "reachable" | "slice" => Ok(Self::Reachable),
            "impact" => Ok(Self::Impact),
            other => Err(format!(
                "unknown graph mode `{other}` (expected `callers`, `callees`, `reachable`, `slice`, or `impact`)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Callers => "callers",
            Self::Callees => "callees",
            Self::Reachable => "reachable",
            Self::Impact => "impact",
        }
    }

    pub fn is_forward(self) -> bool {
        matches!(self, Self::Callees | Self::Reachable)
    }

    pub fn effective_depth(self, requested: usize) -> usize {
        match self {
            Self::Callers | Self::Callees => 1,
            Self::Reachable | Self::Impact => requested.clamp(1, MAX_DEPTH),
        }
    }
}

/// Validated query parameters shared by CLI and MCP.
#[derive(Clone, Debug)]
pub struct GraphQuery {
    pub mode: GraphMode,
    pub symbol: String,
    pub depth: usize,
    pub max_nodes: usize,
    pub include_indirect: bool,
    pub files_only: bool,
}

impl GraphQuery {
    pub fn validate_symbol(raw: &str) -> Result<String, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("`symbol` must not be empty".into());
        }
        if s.len() > 200 || s.chars().any(char::is_whitespace) {
            return Err(format!(
                "`symbol` must be a single identifier without whitespace (got {s:?})"
            ));
        }
        // Accept `foo`, `Cls::foo`, `obj.foo`, `ptr->foo`; resolve bare tail for graph lookup.
        let bare = s
            .rsplit(['.', ':', '>'])
            .next()
            .unwrap_or(s)
            .trim();
        if bare.is_empty() {
            return Err(format!("invalid symbol `{s}`"));
        }
        Ok(bare.to_string())
    }
}

/// One symbol definition location discovered in the index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolDef {
    pub path: String,
    pub line: u64,
    pub kind: String,
}

/// One directed edge in the returned call graph.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GraphEdge {
    pub caller: String,
    pub callee: String,
    pub kind: String,
    pub path: String,
    pub line: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
}

/// One node visited during traversal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub symbol: String,
    pub depth: usize,
    pub via_indirect: bool,
    pub defined_in: Vec<SymbolDef>,
}

/// Traversal counters and honesty markers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphStats {
    pub files_count: usize,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub direct_edges: usize,
    pub indirect_edges: usize,
    pub unresolved_indirect_filtered: usize,
    pub depth_reached: usize,
    pub truncated: bool,
}

/// Complete structured response for CLI `--json` and MCP `xerj_call_graph`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphResult {
    pub mode: String,
    pub symbol: String,
    pub depth_limit: usize,
    pub include_indirect: bool,
    pub seed_definitions: Vec<SymbolDef>,
    pub files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entry_points: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<GraphNode>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<GraphEdge>,
    pub stats: GraphStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Parsed edges and definitions extracted from one indexed code file document.
#[derive(Clone, Debug)]
pub struct FileCallDoc {
    pub path: String,
    pub defs: HashMap<String, Vec<SymbolDef>>,
    pub edges: Vec<GraphEdge>,
}

/// Return concrete index names from `/_mapping` that have call-graph fields
/// (`cg_callers` or `cg_callees`). Returns `None` if mapping could not be read.
pub fn call_graph_indices(mapping: Option<&Value>) -> Option<Vec<String>> {
    let obj = mapping?.as_object()?;
    let mut out: Vec<String> = obj
        .iter()
        .filter_map(|(name, m)| {
            let has_callers = m.pointer("/mappings/properties/cg_callers").is_some();
            let has_callees = m.pointer("/mappings/properties/cg_callees").is_some();
            (has_callers || has_callees).then(|| name.clone())
        })
        .collect();
    out.sort();
    Some(out)
}

/// Return concrete index names from `/_mapping` that map symbol definitions (`name` + `kind`).
pub fn symbol_def_indices(mapping: Option<&Value>) -> Vec<String> {
    let Some(obj) = mapping.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out: Vec<String> = obj
        .iter()
        .filter_map(|(name, m)| {
            let has_name = m.pointer("/mappings/properties/name").is_some();
            let has_kind = m.pointer("/mappings/properties/kind").is_some();
            (has_name && has_kind).then(|| name.clone())
        })
        .collect();
    out.sort();
    out
}

/// Build an ES query fetching code file documents whose `cg_callers` matches any symbol in `callers`.
pub fn query_files_by_callers(callers: &[String]) -> Value {
    json!({
        "query": {
            "terms": { "cg_callers": callers }
        },
        "_source": ["ax_path", "path", "title", "symbols", "calls"],
        "size": PAGE_SIZE
    })
}

/// Build an ES query fetching code file documents calling (or fn-ptr referencing) any symbol in `callees`.
pub fn query_files_by_callees(callees: &[String], include_indirect: bool) -> Value {
    let mut should = vec![json!({ "terms": { "cg_callees": callees } })];
    if include_indirect {
        should.push(json!({ "terms": { "cg_fn_ptrs": callees } }));
    }
    json!({
        "query": {
            "bool": {
                "should": should,
                "minimum_should_match": 1
            }
        },
        "_source": ["ax_path", "path", "title", "symbols", "calls"],
        "size": PAGE_SIZE
    })
}

/// Build an ES query resolving symbol definitions (`name.keyword` or `name`) for a batch of identifiers.
pub fn query_symbol_defs(symbols: &[String], use_keyword_subfield: bool) -> Value {
    let field = if use_keyword_subfield { "name.keyword" } else { "name" };
    json!({
        "query": {
            "bool": {
                "filter": [
                    { "terms": { field: symbols } }
                ]
            }
        },
        "_source": ["ax_path", "path", "title", "name", "kind", "line", "start_line"],
        "size": PAGE_SIZE
    })
}

/// Check whether `name` has a `.keyword` multifield in `mapping`.
pub fn index_has_name_keyword(mapping: Option<&Value>, index: &str) -> bool {
    mapping
        .and_then(|m| m.get(index))
        .and_then(|m| m.pointer("/mappings/properties/name/fields/keyword"))
        .is_some()
}

/// Extract hit file path from an ES hit (`ax_path` -> `path` -> `title` -> `_id`).
pub fn hit_path(hit: &Value) -> String {
    let src = &hit["_source"];
    ["ax_path", "path", "title"]
        .iter()
        .find_map(|k| {
            src.get(*k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| hit.get("_id").and_then(Value::as_str))
        .unwrap_or("?")
        .to_string()
}

/// Parse one file-document search hit into its call edges and local symbol definitions.
pub fn parse_file_hit(hit: &Value) -> FileCallDoc {
    let path = hit_path(hit);
    let src = &hit["_source"];
    let mut defs: HashMap<String, Vec<SymbolDef>> = HashMap::new();
    if let Some(syms) = src.get("symbols").and_then(Value::as_array) {
        for s in syms {
            let Some(name) = s.get("name").and_then(Value::as_str) else {
                continue;
            };
            let kind = s.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
            let line = s
                .get("line")
                .or_else(|| s.get("start_line"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            defs.entry(name.to_string()).or_default().push(SymbolDef {
                path: path.clone(),
                line,
                kind,
            });
        }
    }
    let mut edges = Vec::new();
    if let Some(calls) = src.get("calls").and_then(Value::as_array) {
        for c in calls {
            let (Some(caller), Some(callee)) = (
                c.get("caller").and_then(Value::as_str),
                c.get("callee").and_then(Value::as_str),
            ) else {
                continue;
            };
            let kind = c.get("kind").and_then(Value::as_str).unwrap_or("call").to_string();
            let line = c.get("line").and_then(Value::as_u64).unwrap_or(0);
            let qualified = c
                .get("qualified")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            edges.push(GraphEdge {
                caller: caller.to_string(),
                callee: callee.to_string(),
                kind,
                path: path.clone(),
                line,
                qualified,
            });
        }
    }
    FileCallDoc { path, defs, edges }
}

/// Parse symbol-definition hits from `query_symbol_defs` into `symbol -> Vec<SymbolDef>`.
pub fn parse_def_hits(hits: &[Value], into: &mut HashMap<String, Vec<SymbolDef>>) {
    for hit in hits {
        let src = &hit["_source"];
        let Some(name) = src.get("name").and_then(Value::as_str) else {
            continue;
        };
        let kind = src.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
        let line = src
            .get("line")
            .or_else(|| src.get("start_line"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let path = hit_path(hit);
        let entry = into.entry(name.to_string()).or_default();
        let def = SymbolDef { path, line, kind };
        if !entry.contains(&def) {
            entry.push(def);
        }
    }
}

pub fn is_callable_def(def: &SymbolDef) -> bool {
    CALLABLE_KINDS.contains(&def.kind.as_str())
}

/// Incremental BFS state shared by blocking CLI and async MCP executors.
pub struct TraversalState {
    pub query: GraphQuery,
    pub depth_limit: usize,
    pub visited: BTreeMap<String, (usize, bool)>, // symbol -> (depth, via_indirect)
    pub frontier: VecDeque<(String, usize)>,
    pub edges: BTreeSet<GraphEdge>,
    pub defs: HashMap<String, Vec<SymbolDef>>,
    pub known_callables: HashMap<String, bool>,
    pub files: BTreeSet<String>,
    pub unresolved_indirect_filtered: usize,
    pub depth_reached: usize,
    pub truncated: bool,
}

impl TraversalState {
    pub fn new(query: GraphQuery) -> Self {
        let depth_limit = query.mode.effective_depth(query.depth);
        let mut visited = BTreeMap::new();
        visited.insert(query.symbol.clone(), (0, false));
        let mut frontier = VecDeque::new();
        frontier.push_back((query.symbol.clone(), 0));
        Self {
            query,
            depth_limit,
            visited,
            frontier,
            edges: BTreeSet::new(),
            defs: HashMap::new(),
            known_callables: HashMap::new(),
            files: BTreeSet::new(),
            unresolved_indirect_filtered: 0,
            depth_reached: 0,
            truncated: false,
        }
    }

    /// Pop the next batch of frontier symbols all sharing the same BFS depth.
    pub fn pop_frontier_batch(&mut self) -> Option<(usize, Vec<String>)> {
        let &(_, depth) = self.frontier.front()?;
        if depth >= self.depth_limit {
            self.frontier.clear();
            return None;
        }
        let mut batch = Vec::new();
        while let Some(&(_, d)) = self.frontier.front() {
            if d != depth || batch.len() >= TERMS_BATCH {
                break;
            }
            if let Some((sym, _)) = self.frontier.pop_front() {
                batch.push(sym);
            }
        }
        (!batch.is_empty()).then_some((depth, batch))
    }

    /// Collect candidate indirect `fn_ptr` callees from `docs` that are not yet verified in `known_callables`.
    pub fn unverified_indirect_targets(&self, docs: &[FileCallDoc], batch_set: &HashSet<&str>) -> Vec<String> {
        if !self.query.include_indirect || !self.query.mode.is_forward() {
            return Vec::new();
        }
        let mut unknown = BTreeSet::new();
        for doc in docs {
            for e in &doc.edges {
                if e.kind == "fn_ptr"
                    && batch_set.contains(e.caller.as_str())
                    && !self.known_callables.contains_key(&e.callee)
                {
                    unknown.insert(e.callee.clone());
                }
            }
        }
        unknown.into_iter().collect()
    }

    /// Record lookup results for `candidates` from `defs`.
    pub fn record_callable_lookup(&mut self, candidates: &[String]) {
        for sym in candidates {
            let ok = self
                .defs
                .get(sym)
                .is_some_and(|list| list.iter().any(is_callable_def));
            self.known_callables.insert(sym.clone(), ok);
        }
    }

    /// Merge one batch of file documents into the traversal frontier.
    pub fn absorb_batch(&mut self, depth: usize, batch: &[String], docs: Vec<FileCallDoc>) {
        let batch_set: HashSet<&str> = batch.iter().map(String::as_str).collect();
        let forward = self.query.mode.is_forward();

        for doc in docs {
            for (sym, sym_defs) in doc.defs {
                let entry = self.defs.entry(sym.clone()).or_default();
                for d in sym_defs {
                    if !entry.contains(&d) {
                        entry.push(d);
                    }
                }
            }
            for edge in doc.edges {
                let is_indirect = edge.kind == "fn_ptr";
                if is_indirect && !self.query.include_indirect {
                    continue;
                }
                if forward {
                    if !batch_set.contains(edge.caller.as_str()) {
                        continue;
                    }
                    if is_indirect && !self.known_callables.get(&edge.callee).copied().unwrap_or(false) {
                        self.unresolved_indirect_filtered += 1;
                        continue;
                    }
                    self.files.insert(edge.path.clone());
                    let next = edge.callee.clone();
                    self.edges.insert(edge);
                    self.visit_next(next, depth + 1, is_indirect);
                } else {
                    if !batch_set.contains(edge.callee.as_str()) {
                        continue;
                    }
                    self.files.insert(edge.path.clone());
                    let next = edge.caller.clone();
                    self.edges.insert(edge);
                    // `<module>` top-level dispatch tables are terminal roots; do not expand them further.
                    if next != "<module>" {
                        self.visit_next(next, depth + 1, is_indirect);
                    } else if !self.visited.contains_key(&next) {
                        self.visited.insert(next, (depth + 1, is_indirect));
                        self.depth_reached = self.depth_reached.max(depth + 1);
                    }
                }
            }
        }
    }

    fn visit_next(&mut self, sym: String, next_depth: usize, via_indirect: bool) {
        if let Some(existing) = self.visited.get_mut(&sym) {
            if !via_indirect {
                existing.1 = false;
            }
            return;
        }
        if self.visited.len() >= self.query.max_nodes {
            self.truncated = true;
            return;
        }
        self.visited.insert(sym.clone(), (next_depth, via_indirect));
        self.depth_reached = self.depth_reached.max(next_depth);
        if next_depth < self.depth_limit {
            self.frontier.push_back((sym, next_depth));
        }
    }

    /// Symbols visited whose definition locations should be hydrated from the
    /// index. Hydrates every visited non-`<module>` symbol (not only absent
    /// keys) because a calling C/C++ file often contains an `extern` prototype
    /// with the same name as the implementation in another translation unit.
    pub fn symbols_needing_defs(&self) -> Vec<String> {
        self.visited
            .keys()
            .filter(|s| s.as_str() != "<module>")
            .cloned()
            .collect()
    }

    /// Finalize into a deterministic [`GraphResult`].
    pub fn finish(mut self, note: Option<String>) -> GraphResult {
        // Include definition files of every visited node in the file slice.
        for sym in self.visited.keys() {
            if let Some(list) = self.defs.get(sym) {
                for d in list {
                    self.files.insert(d.path.clone());
                }
            }
        }

        let seed_definitions = self
            .defs
            .get(&self.query.symbol)
            .cloned()
            .unwrap_or_default();

        let mut direct_edges = 0usize;
        let mut indirect_edges = 0usize;
        for e in &self.edges {
            if e.kind == "fn_ptr" {
                indirect_edges += 1;
            } else {
                direct_edges += 1;
            }
        }

        // For `impact` (reverse BFS), entry points are visited non-seed callers that have no
        // incoming edge inside the discovered subgraph.
        let mut entry_points = Vec::new();
        if self.query.mode == GraphMode::Impact {
            let called_inside: HashSet<&str> = self.edges.iter().map(|e| e.callee.as_str()).collect();
            for sym in self.visited.keys() {
                if sym != &self.query.symbol && !called_inside.contains(sym.as_str()) {
                    entry_points.push(sym.clone());
                }
            }
        }

        let mut nodes: Vec<GraphNode> = self
            .visited
            .into_iter()
            .map(|(symbol, (depth, via_indirect))| {
                let mut defined_in = self.defs.remove(&symbol).unwrap_or_default();
                defined_in.sort();
                defined_in.dedup();
                GraphNode {
                    symbol,
                    depth,
                    via_indirect,
                    defined_in,
                }
            })
            .collect();
        nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.symbol.cmp(&b.symbol)));

        let edges_vec: Vec<GraphEdge> = self.edges.into_iter().collect();
        let files_vec: Vec<String> = self.files.into_iter().collect();
        let stats = GraphStats {
            files_count: files_vec.len(),
            nodes_count: nodes.len(),
            edges_count: edges_vec.len(),
            direct_edges,
            indirect_edges,
            unresolved_indirect_filtered: self.unresolved_indirect_filtered,
            depth_reached: self.depth_reached,
            truncated: self.truncated,
        };

        GraphResult {
            mode: self.query.mode.as_str().to_string(),
            symbol: self.query.symbol,
            depth_limit: self.depth_limit,
            include_indirect: self.query.include_indirect,
            seed_definitions,
            files: files_vec,
            entry_points,
            nodes: if self.query.files_only { Vec::new() } else { nodes },
            edges: if self.query.files_only { Vec::new() } else { edges_vec },
            stats,
            note,
        }
    }
}

/// Format a [`GraphResult`] for terminal output (`--files` or full tree view).
pub fn format_cli_output(res: &GraphResult, files_only: bool) -> String {
    if files_only {
        return res.files.join("\n");
    }
    let mut out = String::new();
    out.push_str(&format!(
        "xerj graph {} `{}` — {} file(s), {} symbol(s), {} edge(s) ({} direct, {} indirect, depth {}/{}{})\n",
        res.mode,
        res.symbol,
        res.stats.files_count,
        res.stats.nodes_count,
        res.stats.edges_count,
        res.stats.direct_edges,
        res.stats.indirect_edges,
        res.stats.depth_reached,
        res.depth_limit,
        if res.stats.truncated { ", truncated" } else { "" }
    ));
    if let Some(note) = &res.note {
        out.push_str(&format!("note: {note}\n"));
    }
    if !res.seed_definitions.is_empty() {
        out.push_str("\ndefinitions:\n");
        for d in &res.seed_definitions {
            out.push_str(&format!("  {}:{} ({})\n", d.path, d.line, d.kind));
        }
    }
    if !res.entry_points.is_empty() {
        out.push_str("\ncandidate entry points:\n");
        for ep in &res.entry_points {
            out.push_str(&format!("  {ep}\n"));
        }
    }
    if !res.files.is_empty() {
        out.push_str("\nfiles:\n");
        for f in &res.files {
            out.push_str(&format!("  {f}\n"));
        }
    }
    if !res.edges.is_empty() {
        out.push_str("\nedges:\n");
        for e in &res.edges {
            let arrow = if e.kind == "fn_ptr" { "=[fn_ptr]=>" } else { "->" };
            let qual = e
                .qualified
                .as_deref()
                .map(|q| format!(" [{q}]"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {} {} {}  ({}:{}{})\n",
                e.caller, arrow, e.callee, e.path, e.line, qual
            ));
        }
    }
    out
}

/// Blocking executor for the CLI (`xerj graph ...`).
pub fn execute_blocking(es: &Es, pattern: &str, query: GraphQuery) -> Result<GraphResult, String> {
    let raw_mapping = es.get_json(&format!("/{pattern}/_mapping")).ok();
    let cg_indices = call_graph_indices(raw_mapping.as_ref()).unwrap_or_default();
    if cg_indices.is_empty() {
        return Ok(GraphResult {
            mode: query.mode.as_str().to_string(),
            symbol: query.symbol,
            depth_limit: query.mode.effective_depth(query.depth),
            include_indirect: query.include_indirect,
            seed_definitions: Vec::new(),
            files: Vec::new(),
            entry_points: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            stats: GraphStats::default(),
            note: Some(format!(
                "No index matching `{pattern}` maps call-graph fields (`cg_callers`/`cg_callees`). \
                 Re-index the source folder with `xerj autoindex --fresh <folder>`."
            )),
        });
    }
    let def_indices = symbol_def_indices(raw_mapping.as_ref());
    let mut state = TraversalState::new(query);

    // Hydrate seed definitions upfront.
    hydrate_defs_blocking(
        es,
        &def_indices,
        raw_mapping.as_ref(),
        &[state.query.symbol.clone()],
        &mut state.defs,
    );

    while let Some((depth, batch)) = state.pop_frontier_batch() {
        let body = if state.query.mode.is_forward() {
            query_files_by_callers(&batch)
        } else {
            query_files_by_callees(&batch, state.query.include_indirect)
        };
        let mut docs = Vec::new();
        for idx in &cg_indices {
            if let Ok(resp) = es.search(idx, &body) {
                if let Some(hits) = resp.pointer("/hits/hits").and_then(Value::as_array) {
                    for h in hits {
                        docs.push(parse_file_hit(h));
                    }
                }
            }
        }
        let batch_set: HashSet<&str> = batch.iter().map(String::as_str).collect();
        let unverified = state.unverified_indirect_targets(&docs, &batch_set);
        if !unverified.is_empty() {
            hydrate_defs_blocking(
                es,
                &def_indices,
                raw_mapping.as_ref(),
                &unverified,
                &mut state.defs,
            );
            state.record_callable_lookup(&unverified);
        }
        state.absorb_batch(depth, &batch, docs);
    }

    let missing = state.symbols_needing_defs();
    if !missing.is_empty() {
        hydrate_defs_blocking(
            es,
            &def_indices,
            raw_mapping.as_ref(),
            &missing,
            &mut state.defs,
        );
    }

    Ok(state.finish(None))
}

fn hydrate_defs_blocking(
    es: &Es,
    def_indices: &[String],
    raw_mapping: Option<&Value>,
    symbols: &[String],
    into: &mut HashMap<String, Vec<SymbolDef>>,
) {
    if def_indices.is_empty() || symbols.is_empty() {
        return;
    }
    for chunk in symbols.chunks(TERMS_BATCH) {
        let batch: Vec<String> = chunk.to_vec();
        for idx in def_indices {
            let kw = index_has_name_keyword(raw_mapping, idx);
            let body = query_symbol_defs(&batch, kw);
            if let Ok(resp) = es.search(idx, &body) {
                if let Some(hits) = resp.pointer("/hits/hits").and_then(Value::as_array) {
                    parse_def_hits(hits, into);
                }
            }
        }
    }
}

/// CLI entrypoint for `xerj graph <mode> [options] <symbol>`.
pub fn run_graph_cli() -> i32 {
    let args: Vec<String> = std::env::args().skip(2).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return 0;
    }

    let mode = match GraphMode::parse(&args[0]) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("xerj graph: {e}\n\n{USAGE}");
            return 2;
        }
    };

    let mut url = std::env::var("XERJ_URL").unwrap_or_default();
    let mut api_key = std::env::var("XERJ_API_KEY").ok();
    let mut prefix = "ax".to_string();
    let mut explicit_index: Option<String> = None;
    let mut depth = DEFAULT_DEPTH;
    let mut max_nodes = DEFAULT_MAX_NODES;
    let mut include_indirect = true;
    let mut files_only = false;
    let mut as_json = false;
    let mut symbol: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--files" => files_only = true,
            "--json" => as_json = true,
            "--no-indirect" => include_indirect = false,
            "--url" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("xerj graph: --url needs a value");
                    return 2;
                };
                url = v.clone();
            }
            "--api-key" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("xerj graph: --api-key needs a value");
                    return 2;
                };
                api_key = Some(v.clone());
            }
            "--prefix" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("xerj graph: --prefix needs a value");
                    return 2;
                };
                prefix = v.clone();
            }
            "--index" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("xerj graph: --index needs a value");
                    return 2;
                };
                explicit_index = Some(v.clone());
            }
            "--depth" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("xerj graph: --depth must be an integer 1..={MAX_DEPTH}");
                    return 2;
                };
                if !(1..=MAX_DEPTH).contains(&v) {
                    eprintln!("xerj graph: --depth must be in 1..={MAX_DEPTH}");
                    return 2;
                }
                depth = v;
            }
            "--max-nodes" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("xerj graph: --max-nodes must be an integer 1..={MAX_NODES_CAP}");
                    return 2;
                };
                if !(1..=MAX_NODES_CAP).contains(&v) {
                    eprintln!("xerj graph: --max-nodes must be in 1..={MAX_NODES_CAP}");
                    return 2;
                }
                max_nodes = v;
            }
            other if other.starts_with('-') => {
                eprintln!("xerj graph: unknown flag `{other}`");
                return 2;
            }
            pos => {
                if symbol.is_some() {
                    eprintln!("xerj graph: unexpected extra argument `{pos}`");
                    return 2;
                }
                symbol = Some(pos.to_string());
            }
        }
        i += 1;
    }

    let Some(raw_symbol) = symbol else {
        eprintln!("xerj graph: missing <symbol>\n\n{USAGE}");
        return 2;
    };
    let validated_symbol = match GraphQuery::validate_symbol(&raw_symbol) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("xerj graph: {e}");
            return 2;
        }
    };

    let pattern = match explicit_index {
        Some(idx) if !idx.trim().is_empty() => idx.trim().to_string(),
        _ => match crate::search::resolve_prefix(&prefix) {
            Ok(resolved) => resolved.pattern,
            Err(e) => {
                eprintln!("xerj graph: {e}");
                return 2;
            }
        },
    };

    if url.is_empty() {
        url = xerj_common::localnode::default_url();
    }
    xerj_common::localnode::ensure_for_cli("xerj graph", &url);
    if api_key.is_none() && xerj_common::localauth::url_is_loopback(&url) {
        if let Some(found) =
            xerj_common::localauth::discover_local_admin_key_for_url_with_origin(&url)
        {
            api_key = Some(found.key);
        }
    }

    let es = match Es::new(&url, api_key) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xerj graph: invalid node URL `{url}`: {e}");
            return 2;
        }
    };
    if let Err(e) = es.ping() {
        if Es::ping_failure_is_auth(&e) {
            eprintln!("xerj graph: authentication failed against {url}.\n{e:#}");
            return 2;
        }
        eprintln!(
            "xerj graph: no XERJ node reachable at {url} ({e}).\n\
             Start one and index a source folder first:\n  \
             xerj --insecure --data-dir ~/xerj-data &\n  \
             xerj autoindex <folder>"
        );
        return 2;
    }

    let query = GraphQuery {
        mode,
        symbol: validated_symbol,
        depth,
        max_nodes,
        include_indirect,
        files_only,
    };

    let res = match execute_blocking(&es, &pattern, query) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("xerj graph: {e}");
            return 1;
        }
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        let rendered = format_cli_output(&res, files_only);
        if !rendered.is_empty() {
            println!("{rendered}");
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(path: &str, defs: &[(&str, &str, u64)], edges: &[(&str, &str, &str, u64)]) -> FileCallDoc {
        let mut def_map: HashMap<String, Vec<SymbolDef>> = HashMap::new();
        for &(name, kind, line) in defs {
            def_map.entry(name.into()).or_default().push(SymbolDef {
                path: path.into(),
                line,
                kind: kind.into(),
            });
        }
        let edges = edges
            .iter()
            .map(|&(caller, callee, kind, line)| GraphEdge {
                caller: caller.into(),
                callee: callee.into(),
                kind: kind.into(),
                path: path.into(),
                line,
                qualified: None,
            })
            .collect();
        FileCallDoc {
            path: path.into(),
            defs: def_map,
            edges,
        }
    }

    #[test]
    fn forward_reachable_follows_direct_and_verified_fn_ptr_edges_and_drops_data_vars() {
        let d_nego = doc(
            "libfreerdp/core/nego.c",
            &[("nego_recv", "function", 10), ("nego_send", "function", 40)],
            &[
                ("nego_recv", "tpdu_read", "call", 15),
                ("nego_recv", "nego_send", "fn_ptr", 18),
                ("nego_recv", "ctx_var", "fn_ptr", 19),
                ("nego_send", "Stream_Write", "call", 50),
            ],
        );
        let d_tpdu = doc(
            "libfreerdp/core/tpdu.c",
            &[("tpdu_read", "function", 5)],
            &[("tpdu_read", "tpkt_read", "call", 12)],
        );
        let d_tpkt = doc(
            "libfreerdp/core/tpkt.c",
            &[("tpkt_read", "function", 1)],
            &[],
        );

        let mut st = TraversalState::new(GraphQuery {
            mode: GraphMode::Reachable,
            symbol: "nego_recv".into(),
            depth: 6,
            max_nodes: 100,
            include_indirect: true,
            files_only: false,
        });
        st.defs.insert(
            "nego_send".into(),
            vec![SymbolDef {
                path: "libfreerdp/core/nego.c".into(),
                line: 40,
                kind: "function".into(),
            }],
        );
        st.defs.insert(
            "tpkt_read".into(),
            vec![SymbolDef {
                path: "libfreerdp/core/tpkt.c".into(),
                line: 1,
                kind: "function".into(),
            }],
        );

        let (d0, b0) = st.pop_frontier_batch().unwrap();
        assert_eq!(d0, 0);
        let b0_set: HashSet<&str> = b0.iter().map(String::as_str).collect();
        let unverified = st.unverified_indirect_targets(&[d_nego.clone()], &b0_set);
        assert!(unverified.contains(&"nego_send".to_string()));
        assert!(unverified.contains(&"ctx_var".to_string()));
        st.record_callable_lookup(&unverified);
        st.absorb_batch(d0, &b0, vec![d_nego.clone()]);

        let (d1, b1) = st.pop_frontier_batch().unwrap();
        assert_eq!(d1, 1);
        st.absorb_batch(d1, &b1, vec![d_nego, d_tpdu, d_tpkt]);

        let res = st.finish(None);
        assert_eq!(
            res.files,
            vec![
                "libfreerdp/core/nego.c",
                "libfreerdp/core/tpdu.c",
                "libfreerdp/core/tpkt.c"
            ]
        );
        assert_eq!(res.stats.indirect_edges, 1);
        assert_eq!(res.stats.unresolved_indirect_filtered, 1);
        assert!(res.nodes.iter().any(|n| n.symbol == "Stream_Write"));
        assert!(!res.nodes.iter().any(|n| n.symbol == "ctx_var"));
    }

    #[test]
    fn reverse_impact_discovers_candidate_entry_points() {
        let d1 = doc(
            "a.c",
            &[("sink", "function", 1), ("mid", "function", 10)],
            &[("mid", "sink", "call", 12)],
        );
        let d2 = doc(
            "b.c",
            &[("entry_http", "function", 5)],
            &[("entry_http", "mid", "call", 8)],
        );

        let mut st = TraversalState::new(GraphQuery {
            mode: GraphMode::Impact,
            symbol: "sink".into(),
            depth: 6,
            max_nodes: 100,
            include_indirect: true,
            files_only: false,
        });

        let (d0, b0) = st.pop_frontier_batch().unwrap();
        st.absorb_batch(d0, &b0, vec![d1]);
        let (depth1, b1) = st.pop_frontier_batch().unwrap();
        st.absorb_batch(depth1, &b1, vec![d2]);

        let res = st.finish(None);
        assert_eq!(res.entry_points, vec!["entry_http"]);
        assert_eq!(res.files, vec!["a.c", "b.c"]);
    }
}
