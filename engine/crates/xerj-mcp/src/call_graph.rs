//! `xerj_call_graph`: AST call-graph & reachability slicing MCP tool.
//!
//! Queries the per-file `calls` + `cg_callers`/`cg_callees`/`cg_fn_ptrs` index
//! populated by `xerj autoindex` during tree-sitter extraction, sharing the exact
//! BFS engine, callable verification, and JSON shape of `xerj graph`.

use std::collections::HashSet;

use serde_json::{json, Value};
use xerj_autoindex::call_graph::{
    call_graph_indices, index_has_name_keyword, parse_def_hits, parse_file_hit,
    query_files_by_callees, query_files_by_callers, query_symbol_defs, symbol_def_indices,
    GraphMode, GraphQuery, GraphResult, GraphStats, TraversalState, DEFAULT_DEPTH,
    DEFAULT_MAX_NODES, MAX_DEPTH, MAX_NODES_CAP, TERMS_BATCH,
};

use crate::{
    engine_request, fetch_mapping, opt_u64, search_index, token_budget, tool_text, Ctx, Method,
};

pub(crate) fn spec() -> Value {
    json!({
        "name": "xerj_call_graph",
        "description": concat!(
            "AST-based call graph and entry-point reachability slicer over an autoindexed ",
            "source codebase (same engine as `xerj graph`). ",
            "Use ONLY when local source code is indexed (OSS or source-available audits); ",
            "skip for black-box or closed-source targets with no source index. ",
            "Modes: `reachable` (alias `slice`) runs transitive forward BFS from an entry-point ",
            "symbol and returns the bounded file slice + call edges; `impact` runs transitive ",
            "reverse BFS from a dangerous sink to find candidate entry points and files that ",
            "reach it; `callers` returns 1-hop direct callers; `callees` returns 1-hop direct ",
            "callees. Set `files_only: true` for a minimal sorted file list (ideal for scoping ",
            "sub-agent briefs). By default (`include_indirect: true`), synthetic function-pointer, ",
            "dispatch-table, and callback edges are included after verifying each target exists ",
            "as a callable symbol definition in the index. Static AST reachability is a lead, ",
            "not runtime validation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Entry-point or sink identifier, e.g. `nego_recv`, `Stream_Write`, or `Rdp::nego_recv`. No whitespace."
                },
                "mode": {
                    "type": "string",
                    "enum": ["reachable", "impact", "callers", "callees", "slice"],
                    "default": "reachable",
                    "description": "`reachable`/`slice` (forward BFS), `impact` (reverse BFS from sink), `callers` (1-hop in), or `callees` (1-hop out)."
                },
                "files_only": {
                    "type": "boolean",
                    "default": false,
                    "description": "When true, omit `nodes` and `edges` and return only the sorted `files` slice + `stats` + `entry_points`."
                },
                "depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DEPTH,
                    "default": DEFAULT_DEPTH,
                    "description": "Maximum BFS depth for `reachable`/`impact` (1..=20, default 6). Ignored for 1-hop `callers`/`callees`."
                },
                "max_nodes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_NODES_CAP,
                    "default": DEFAULT_MAX_NODES,
                    "description": "Maximum symbols visited before truncating (1..=2000, default 250)."
                },
                "include_indirect": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include verified synthetic function-pointer / dispatch-table / callback edges (default true)."
                },
                "prefix": {
                    "type": "string",
                    "description": "Autoindex prefix: project searches project-*. Cannot be combined with a non-empty index. Defaults to ax."
                },
                "index": {
                    "type": "string",
                    "description": "Explicit index name or pattern instead of prefix."
                },
                "max_tokens": crate::max_tokens_arg_schema()
            },
            "required": ["symbol"]
        }
    })
}

fn opt_bool(args: &Value, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(format!("`{key}` must be a boolean")),
    }
}

pub(crate) async fn run(ctx: &Ctx, args: &Value) -> Value {
    let validated = (|| {
        let raw_sym = args
            .get("symbol")
            .and_then(Value::as_str)
            .ok_or_else(|| "`symbol` is required, for example {\"symbol\":\"nego_recv\"}".to_string())?;
        let symbol = GraphQuery::validate_symbol(raw_sym)?;
        let mode = match args.get("mode") {
            None | Some(Value::Null) => GraphMode::Reachable,
            Some(Value::String(m)) => GraphMode::parse(m)?,
            _ => return Err("`mode` must be a string".into()),
        };
        let files_only = opt_bool(args, "files_only", false)?;
        let include_indirect = opt_bool(args, "include_indirect", true)?;
        let depth = opt_u64(args, "depth")?.unwrap_or(DEFAULT_DEPTH as u64) as usize;
        if !(1..=MAX_DEPTH).contains(&depth) {
            return Err(format!("`depth` must be an integer from 1 to {MAX_DEPTH}"));
        }
        let max_nodes = opt_u64(args, "max_nodes")?.unwrap_or(DEFAULT_MAX_NODES as u64) as usize;
        if !(1..=MAX_NODES_CAP).contains(&max_nodes) {
            return Err(format!(
                "`max_nodes` must be an integer from 1 to {MAX_NODES_CAP}"
            ));
        }
        let pattern = search_index(args)?;
        let budget = token_budget::opt_max_tokens(args)?;
        Ok((
            pattern,
            GraphQuery {
                mode,
                symbol,
                depth,
                max_nodes,
                include_indirect,
                files_only,
            },
            budget,
        ))
    })();

    let (pattern, query, budget) = match validated {
        Ok(v) => v,
        Err(msg) => return tool_text(msg, true),
    };

    let mapping = fetch_mapping(ctx, &pattern).await;
    let cg_indices = call_graph_indices(mapping.as_ref()).unwrap_or_default();
    if cg_indices.is_empty() {
        let empty = GraphResult {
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
        };
        let text = serde_json::to_string(&empty).unwrap_or_else(|_| "{}".into());
        let hint = crate::search_staleness(ctx, "xerj_call_graph", args).await;
        return crate::apply_staleness(tool_text(text, false), hint);
    }

    let def_indices = symbol_def_indices(mapping.as_ref());
    let mut state = TraversalState::new(query);

    hydrate_defs_async(
        ctx,
        &def_indices,
        mapping.as_ref(),
        &[state.query.symbol.clone()],
        &mut state.defs,
    )
    .await;

    while let Some((depth, batch)) = state.pop_frontier_batch() {
        let body = if state.query.mode.is_forward() {
            query_files_by_callers(&batch)
        } else {
            query_files_by_callees(&batch, state.query.include_indirect)
        };
        let mut docs = Vec::new();
        for idx in &cg_indices {
            if let Some(hits) = search_hits_async(ctx, idx, &body).await {
                for h in hits {
                    docs.push(parse_file_hit(&h));
                }
            }
        }
        let batch_set: HashSet<&str> = batch.iter().map(String::as_str).collect();
        let unverified = state.unverified_indirect_targets(&docs, &batch_set);
        if !unverified.is_empty() {
            hydrate_defs_async(ctx, &def_indices, mapping.as_ref(), &unverified, &mut state.defs)
                .await;
            state.record_callable_lookup(&unverified);
        }
        state.absorb_batch(depth, &batch, docs);
    }

    let missing = state.symbols_needing_defs();
    if !missing.is_empty() {
        hydrate_defs_async(ctx, &def_indices, mapping.as_ref(), &missing, &mut state.defs).await;
    }

    let result = state.finish(None);
    let raw = serde_json::to_string(&result).unwrap_or_else(|_| "{}".into());
    let budgeted = match budget {
        Some(max_tokens) => token_budget::budget_json_response(&raw, max_tokens),
        None => raw,
    };
    let hint = crate::search_staleness(ctx, "xerj_call_graph", args).await;
    crate::apply_staleness(tool_text(budgeted, false), hint)
}

async fn search_hits_async(ctx: &Ctx, index: &str, body: &Value) -> Option<Vec<Value>> {
    let res = engine_request(
        ctx,
        Method::Post,
        &format!("/{}/_search", crate::enc(index)),
        Some(body.clone()),
        None,
        None,
        None,
        true,
    )
    .await;
    if res["isError"] == true {
        return None;
    }
    let text = res["content"][0]["text"].as_str()?;
    let parsed: Value = serde_json::from_str(text).ok()?;
    parsed.pointer("/hits/hits").and_then(Value::as_array).cloned()
}

async fn hydrate_defs_async(
    ctx: &Ctx,
    def_indices: &[String],
    mapping: Option<&Value>,
    symbols: &[String],
    into: &mut std::collections::HashMap<String, Vec<xerj_autoindex::call_graph::SymbolDef>>,
) {
    if def_indices.is_empty() || symbols.is_empty() {
        return;
    }
    for chunk in symbols.chunks(TERMS_BATCH) {
        let batch: Vec<String> = chunk.to_vec();
        for idx in def_indices {
            let kw = index_has_name_keyword(mapping, idx);
            let body = query_symbol_defs(&batch, kw);
            if let Some(hits) = search_hits_async(ctx, idx, &body).await {
                parse_def_hits(&hits, into);
            }
        }
    }
}
