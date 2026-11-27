//! AST-based call-graph and function-pointer/callback edge extraction.
//!
//! Piggybacks on the single `tree-sitter` parse already performed by
//! [`super::code`] so indexing pays zero extra parse cost. Extracts:
//! - `call`: direct function, method, constructor, and macro invocations;
//! - `fn_ptr`: synthetic indirect edges from address-of (`&handler`),
//!   dispatch-table / struct-field initializers (`.recv = nego_recv`,
//!   `ops->recv = nego_recv`), and function references passed as callback
//!   arguments.
//!
//! At query time (`xerj graph` / `xerj_call_graph`), `fn_ptr` candidates are
//! cross-checked against indexed callable definitions so ordinary data
//! variables passed as arguments do not pollute reachability slices.

use std::collections::HashSet;

use tree_sitter::Node;

use super::code::Symbol;

/// Maximum AST nodes visited per file (runaway guard on giant generated code).
const MAX_AST_NODES: usize = 150_000;
/// Maximum unique call edges kept per file.
const MAX_EDGES_PER_FILE: usize = 2_500;
/// Maximum characters kept in a qualified callee expression (`rdp->Recv`).
const MAX_QUALIFIED_CHARS: usize = 160;
/// Maximum characters in a bare callee identifier.
const MAX_IDENT_CHARS: usize = 128;

/// One extracted call or indirect function-pointer edge within a source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallEdge {
    /// Narrowest enclosing callable symbol name, or `"<module>"` at top level.
    pub caller: String,
    /// Bare callee identifier (rightmost name segment).
    pub callee: String,
    /// `"call"` for direct invocations, `"fn_ptr"` for function-pointer/callback refs.
    pub kind: &'static str,
    /// 1-based source line of the call or reference site.
    pub line: usize,
    /// Receiver/qualifier form when different from `callee` (e.g. `rdp->Recv`, `Vec::new`).
    pub qualified: Option<String>,
}

/// Extract direct calls and indirect function-pointer/callback edges from an
/// already-parsed `tree-sitter` syntax tree.
pub(crate) fn extract_calls(
    _lang: &str,
    root: Node<'_>,
    text: &str,
    symbols: &[Symbol],
) -> Vec<CallEdge> {
    let callables: Vec<&Symbol> = symbols
        .iter()
        .filter(|s| is_callable_symbol_kind(&s.kind))
        .collect();

    let mut out = Vec::new();
    let mut seen: HashSet<(String, String, &'static str)> = HashSet::new();
    let mut stack: Vec<Node<'_>> = vec![root];
    let mut visited = 0usize;

    while let Some(node) = stack.pop() {
        if visited >= MAX_AST_NODES || out.len() >= MAX_EDGES_PER_FILE {
            break;
        }
        visited += 1;

        let kind = node.kind();
        if is_skipped_subtree(kind) {
            continue;
        }

        let line = node.start_position().row + 1;

        if is_call_node(kind) {
            if let Some((callee, qualified)) = extract_call_target(node, text) {
                if valid_callee(&callee) {
                    let caller = enclosing_caller(line, &callables);
                    push_edge(&mut out, &mut seen, caller.clone(), callee, "call", line, qualified);
                    // Also capture function-pointer/callback arguments passed to this call.
                    collect_callback_args(node, text, &caller, line, &mut out, &mut seen);
                }
            }
        } else if is_address_of_node(kind, node, text) {
            if let Some((callee, qualified)) = extract_address_of_target(node, text) {
                if valid_fn_ptr_ident(&callee) {
                    let caller = enclosing_caller(line, &callables);
                    if callee != caller {
                        push_edge(&mut out, &mut seen, caller, callee, "fn_ptr", line, qualified);
                    }
                }
            }
        } else if is_assignment_or_init_node(kind) {
            if let Some((callee, qualified)) = extract_assigned_fn_ref(node, text) {
                if valid_fn_ptr_ident(&callee) {
                    let caller = enclosing_caller(line, &callables);
                    if callee != caller {
                        push_edge(&mut out, &mut seen, caller, callee, "fn_ptr", line, qualified);
                    }
                }
            }
        }

        // Push children in reverse so iterative DFS visits in source order.
        let count = node.child_count();
        for i in (0..count).rev() {
            if let Some(child) = node.child(i as u32) {
                stack.push(child);
            }
        }
    }

    out
}

fn push_edge(
    out: &mut Vec<CallEdge>,
    seen: &mut HashSet<(String, String, &'static str)>,
    caller: String,
    callee: String,
    kind: &'static str,
    line: usize,
    qualified: Option<String>,
) {
    if out.len() >= MAX_EDGES_PER_FILE {
        return;
    }
    if seen.insert((caller.clone(), callee.clone(), kind)) {
        out.push(CallEdge {
            caller,
            callee,
            kind,
            line,
            qualified,
        });
    }
}

fn is_callable_symbol_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function" | "method" | "constructor" | "macro" | "subroutine" | "proc"
    )
}

fn enclosing_caller(line: usize, callables: &[&Symbol]) -> String {
    callables
        .iter()
        .filter(|s| s.line <= line && line <= s.end_line)
        .min_by_key(|s| (s.end_line.saturating_sub(s.line), std::cmp::Reverse(s.line)))
        .map(|s| s.name.clone())
        .unwrap_or_else(|| "<module>".to_string())
}

fn is_skipped_subtree(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "char_literal"
            | "character_literal"
            | "template_string"
            | "heredoc_body"
            | "preproc_include"
            | "import_declaration"
            | "import_statement"
            | "use_declaration"
    )
}

fn is_call_node(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression"
            | "call"
            | "method_invocation"
            | "explicit_constructor_invocation"
            | "invocation_expression"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression"
            | "new_expression"
            | "object_creation_expression"
            | "macro_invocation"
            | "message_expression"
    )
}

fn is_address_of_node(kind: &str, node: Node<'_>, text: &str) -> bool {
    if !matches!(
        kind,
        "pointer_expression" | "unary_expression" | "reference_expression"
    ) {
        return false;
    }
    text.get(node.byte_range())
        .map(str::trim_start)
        .is_some_and(|s| s.starts_with('&') && !s.starts_with("&&"))
}

fn is_assignment_or_init_node(kind: &str) -> bool {
    matches!(
        kind,
        "assignment_expression"
            | "assignment"
            | "initializer_pair"
            | "field_initializer"
            | "keyed_element"
            | "pair"
    )
}

fn extract_call_target(node: Node<'_>, text: &str) -> Option<(String, Option<String>)> {
    let kind = node.kind();
    // Java `method_invocation` has `object` + `name`; PHP member/scoped calls have `name`.
    if matches!(
        kind,
        "method_invocation"
            | "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression"
    ) {
        let name_node = node.child_by_field_name("name")?;
        let bare = extract_bare_ident(name_node, text)?;
        let qualifier = node
            .child_by_field_name("object")
            .or_else(|| node.child_by_field_name("scope"))
            .and_then(|o| clean_expr(o, text));
        let qualified = qualifier.map(|q| {
            let sep = if kind == "scoped_call_expression" { "::" } else { "." };
            cap_str(format!("{q}{sep}{bare}"), MAX_QUALIFIED_CHARS)
        });
        return Some((bare, qualified));
    }

    let target = node
        .child_by_field_name("function")
        .or_else(|| node.child_by_field_name("macro"))
        .or_else(|| node.child_by_field_name("constructor"))
        .or_else(|| node.child_by_field_name("method"))
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("type"))
        .or_else(|| first_non_args_named_child(node))?;

    callee_from_expr(target, text)
}

fn first_non_args_named_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node.walk();
    let found = node.named_children(&mut cur).find(|c| {
        !matches!(
            c.kind(),
            "argument_list" | "arguments" | "type_arguments" | "block"
        )
    });
    found
}

fn callee_from_expr(mut node: Node<'_>, text: &str) -> Option<(String, Option<String>)> {
    // Unwrap parenthesized / generic / pointer-deref wrappers (`(*fp)(x)`, `foo::<T>(x)`).
    for _ in 0..6 {
        match node.kind() {
            "parenthesized_expression" | "pointer_expression" | "unary_expression" => {
                if let Some(inner) = node
                    .child_by_field_name("argument")
                    .or_else(|| node.child_by_field_name("value"))
                    .or_else(|| node.named_child(0))
                {
                    node = inner;
                    continue;
                }
            }
            "generic_function" | "template_function" | "instantiation_expression" => {
                if let Some(inner) = node
                    .child_by_field_name("function")
                    .or_else(|| node.child_by_field_name("name"))
                    .or_else(|| node.named_child(0))
                {
                    node = inner;
                    continue;
                }
            }
            _ => {}
        }
        break;
    }

    let full = clean_expr(node, text)?;
    let bare = match node.kind() {
        "identifier"
        | "field_identifier"
        | "property_identifier"
        | "type_identifier"
        | "name"
        | "constant"
        | "simple_identifier" => full.clone(),
        "field_expression"
        | "member_expression"
        | "attribute"
        | "selector_expression"
        | "navigation_expression"
        | "member_access_expression" => {
            let field = node
                .child_by_field_name("field")
                .or_else(|| node.child_by_field_name("property"))
                .or_else(|| node.child_by_field_name("attribute"))
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| last_named_child(node))?;
            extract_bare_ident(field, text)?
        }
        "scoped_identifier"
        | "qualified_identifier"
        | "scoped_type_identifier"
        | "qualified_name"
        | "scope_resolution" => {
            let name = node
                .child_by_field_name("name")
                .or_else(|| last_named_child(node))?;
            extract_bare_ident(name, text)?
        }
        _ => last_ident_segment(&full)?,
    };

    let qualified = (full != bare && !full.contains('\n')).then(|| cap_str(full, MAX_QUALIFIED_CHARS));
    Some((bare, qualified))
}

fn extract_address_of_target(node: Node<'_>, text: &str) -> Option<(String, Option<String>)> {
    let operand = node
        .child_by_field_name("argument")
        .or_else(|| node.child_by_field_name("value"))
        .or_else(|| last_named_child(node))?;
    if !is_ident_like_node(operand.kind()) {
        return None;
    }
    let (bare, qual) = callee_from_expr(operand, text)?;
    let qualified = Some(qual.map_or_else(|| format!("&{bare}"), |q| format!("&{q}")));
    Some((bare, qualified))
}

fn extract_assigned_fn_ref(node: Node<'_>, text: &str) -> Option<(String, Option<String>)> {
    let rhs = node
        .child_by_field_name("right")
        .or_else(|| node.child_by_field_name("value"))
        .or_else(|| {
            // C `initializer_pair`: designator + value (2 named children).
            (node.named_child_count() >= 2)
                .then(|| node.named_child((node.named_child_count() - 1) as u32))
                .flatten()
        })?;

    // Unwrap C/C++ casts `(void*)nego_recv` or `&nego_recv`.
    let target = unwrap_ref_or_cast(rhs, text);
    if !is_ident_like_node(target.kind()) {
        return None;
    }
    let (bare, qual) = callee_from_expr(target, text)?;
    let lhs = node
        .child_by_field_name("left")
        .or_else(|| node.child_by_field_name("designator"))
        .or_else(|| node.child_by_field_name("field"))
        .or_else(|| node.child_by_field_name("key"))
        .or_else(|| node.named_child(0))
        .and_then(|l| clean_expr(l, text));
    let qualified = match (lhs, qual) {
        (Some(l), Some(q)) => Some(cap_str(format!("{l} = {q}"), MAX_QUALIFIED_CHARS)),
        (Some(l), None) => Some(cap_str(format!("{l} = {bare}"), MAX_QUALIFIED_CHARS)),
        (None, q) => q,
    };
    Some((bare, qualified))
}

fn collect_callback_args(
    call_node: Node<'_>,
    text: &str,
    caller: &str,
    line: usize,
    out: &mut Vec<CallEdge>,
    seen: &mut HashSet<(String, String, &'static str)>,
) {
    let args = call_node
        .child_by_field_name("arguments")
        .or_else(|| {
            let mut cur = call_node.walk();
            let found = call_node
                .named_children(&mut cur)
                .find(|c| matches!(c.kind(), "argument_list" | "arguments"));
            found
        });
    let Some(args) = args else {
        return;
    };
    let mut cur = args.walk();
    for arg in args.named_children(&mut cur) {
        let inner = if arg.kind() == "argument" || arg.kind() == "keyword_argument" {
            arg.child_by_field_name("value")
                .or_else(|| last_named_child(arg))
                .unwrap_or(arg)
        } else {
            arg
        };
        let target = unwrap_ref_or_cast(inner, text);
        if !is_ident_like_node(target.kind()) {
            continue;
        }
        if let Some((bare, qual)) = callee_from_expr(target, text) {
            if valid_fn_ptr_ident(&bare) && bare != caller {
                let arg_line = target.start_position().row + 1;
                push_edge(
                    out,
                    seen,
                    caller.to_string(),
                    bare,
                    "fn_ptr",
                    arg_line.max(line),
                    qual,
                );
            }
        }
    }
}

fn unwrap_ref_or_cast<'t>(mut node: Node<'t>, text: &str) -> Node<'t> {
    for _ in 0..4 {
        match node.kind() {
            "cast_expression" => {
                if let Some(v) = node.child_by_field_name("value") {
                    node = v;
                    continue;
                }
            }
            "parenthesized_expression" => {
                if let Some(v) = node.named_child(0) {
                    node = v;
                    continue;
                }
            }
            "pointer_expression" | "unary_expression" | "reference_expression"
                if text
                    .get(node.byte_range())
                    .map(str::trim_start)
                    .is_some_and(|s| s.starts_with('&') && !s.starts_with("&&")) =>
            {
                if let Some(v) = node
                    .child_by_field_name("argument")
                    .or_else(|| node.child_by_field_name("value"))
                    .or_else(|| last_named_child(node))
                {
                    node = v;
                    continue;
                }
            }
            _ => {}
        }
        break;
    }
    node
}

fn is_ident_like_node(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "scoped_identifier"
            | "qualified_identifier"
            | "qualified_name"
            | "field_expression"
            | "member_expression"
            | "attribute"
            | "selector_expression"
    )
}

fn last_named_child(node: Node<'_>) -> Option<Node<'_>> {
    let n = node.named_child_count();
    (n > 0).then(|| node.named_child((n - 1) as u32)).flatten()
}

fn extract_bare_ident(node: Node<'_>, text: &str) -> Option<String> {
    let raw = text.get(node.byte_range())?.trim();
    last_ident_segment(raw)
}

fn clean_expr(node: Node<'_>, text: &str) -> Option<String> {
    let raw = text.get(node.byte_range())?.trim();
    if raw.is_empty() || raw.len() > MAX_QUALIFIED_CHARS * 2 {
        return None;
    }
    let compact: String = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!compact.is_empty()).then_some(compact)
}

fn last_ident_segment(expr: &str) -> Option<String> {
    let tail = expr
        .rsplit(['.', ':', '>', ' '])
        .next()
        .unwrap_or(expr)
        .trim_matches(|c: char| !is_ident_char(c));
    (!tail.is_empty() && tail.len() <= MAX_IDENT_CHARS).then(|| tail.to_string())
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn valid_callee(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_IDENT_CHARS {
        return false;
    }
    let first = name.as_bytes()[0];
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return false;
    }
    if !name.chars().all(is_ident_char) {
        return false;
    }
    !matches!(
        name,
        "if" | "else"
            | "for"
            | "while"
            | "switch"
            | "case"
            | "return"
            | "sizeof"
            | "typeof"
            | "alignof"
            | "offsetof"
            | "delete"
            | "throw"
            | "catch"
            | "try"
            | "await"
            | "yield"
            | "super"
            | "self"
            | "this"
            | "true"
            | "false"
            | "null"
            | "NULL"
            | "nullptr"
            | "None"
            | "nil"
    )
}

fn valid_fn_ptr_ident(name: &str) -> bool {
    // Reject single-char loop vars (`i`, `n`, `p`) and obvious constants (`NULL`, `EOF`, `TRUE`).
    if name.len() < 3 || !valid_callee(name) {
        return false;
    }
    // Pure ALL_CAPS constants without lowercase (e.g. `MAX_BUF`, `EVENT_PDU`) are rarely function names.
    name.bytes().any(|b| b.is_ascii_lowercase())
}

fn cap_str(s: String, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((cut, _)) => format!("{}…", &s[..cut]),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use crate::extract::code::parse_symbols_and_calls_for_lang;

    #[test]
    fn extracts_c_direct_calls_and_function_pointer_dispatch_edges() {
        let src = r#"
static int handle_payload(void *ctx, const char *buf) {
    return Stream_Write(ctx, buf, 64);
}

static int nego_recv(void *rdp) {
    return handle_payload(rdp, "hi");
}

void nego_init(struct Ops *ops) {
    ops->recv = nego_recv;
    register_callback(EVENT_PDU, &handle_payload);
}

static struct Ops global_ops = {
    .recv = nego_recv,
};
"#;
        let (syms, calls) = parse_symbols_and_calls_for_lang("c", src).expect("parse C");
        assert!(syms.iter().any(|s| s.name == "nego_recv"));
        assert!(calls
            .iter()
            .any(|e| e.caller == "handle_payload" && e.callee == "Stream_Write" && e.kind == "call"));
        assert!(calls
            .iter()
            .any(|e| e.caller == "nego_recv" && e.callee == "handle_payload" && e.kind == "call"));
        assert!(calls
            .iter()
            .any(|e| e.caller == "nego_init" && e.callee == "nego_recv" && e.kind == "fn_ptr"));
        assert!(calls
            .iter()
            .any(|e| e.caller == "nego_init" && e.callee == "handle_payload" && e.kind == "fn_ptr"));
        assert!(calls
            .iter()
            .any(|e| e.caller == "<module>" && e.callee == "nego_recv" && e.kind == "fn_ptr"));
        // ALL_CAPS constant `EVENT_PDU` must not be emitted as a fn_ptr edge.
        assert!(!calls.iter().any(|e| e.callee == "EVENT_PDU"));
    }

    #[test]
    fn extracts_rust_and_python_calls() {
        let rust_src = r#"
fn helper(x: i32) -> i32 { x + 1 }
fn entry() {
    let v = Vec::new();
    let _ = helper(42);
    spawn_with(helper);
}
"#;
        let (_, calls) = parse_symbols_and_calls_for_lang("rust", rust_src).expect("parse Rust");
        assert!(calls
            .iter()
            .any(|e| e.caller == "entry" && e.callee == "new" && e.qualified.as_deref() == Some("Vec::new")));
        assert!(calls
            .iter()
            .any(|e| e.caller == "entry" && e.callee == "helper" && e.kind == "call"));
        assert!(calls
            .iter()
            .any(|e| e.caller == "entry" && e.callee == "helper" && e.kind == "fn_ptr"));

        let py_src = r#"
def sink(data):
    return eval(data)

def route(req):
    return sink(req.body)
"#;
        let (_, py_calls) = parse_symbols_and_calls_for_lang("python", py_src).expect("parse Python");
        assert!(py_calls
            .iter()
            .any(|e| e.caller == "route" && e.callee == "sink" && e.kind == "call"));
        assert!(py_calls
            .iter()
            .any(|e| e.caller == "sink" && e.callee == "eval" && e.kind == "call"));
    }
}
