# Using XERJ's Call Graph with LooM (OSS / Source-Available VR)

This fork extends `xerj-autoindex`, the `xerj` CLI, and `xerj-mcp` with AST-based
call-graph extraction and entry-point reachability slicing designed for
vulnerability research workflows in LooM.

## What Was Added

1. **Zero-extra-parse AST call-graph extraction (`xerj-autoindex`)**
   - Reuses the existing `tree-sitter` parse in `extract/code.rs` across all
     supported source grammars (C, C++, Rust, Go, Python, JS/TS/TSX, Java, PHP,
     C#, Ruby, Swift, Kotlin, Zig, etc.).
   - Emits per-file `calls` edges (`caller`, `callee`, `kind`, `line`,
     `qualified`) plus exact `keyword` sidecar arrays (`cg_callers`,
     `cg_callees`, `cg_fn_ptrs`):
     - `call`: direct function, method, constructor, and macro invocations.
     - `fn_ptr`: synthetic indirect edges from address-of (`&handler`),
       dispatch-table / struct-field assignments and initializers
       (`.recv = nego_recv`, `ops->recv = nego_recv`), and callback arguments.
   - At query time, forward `fn_ptr` edges are verified against indexed callable
     definitions (`function`/`method`/`constructor`/`macro`) so plain data
     variables passed as arguments are filtered out automatically.

2. **CLI slicing (`xerj graph`)**
   ```sh
   # Start local node (keep data dir outside the target repo)
   xerj --data-dir ~/xerj-data &
   export XERJ_API_KEY="$(cat ~/xerj-data/admin.key)"

   # Index a source-available target (e.g., FreeRDP)
   xerj autoindex --prefix freerdp /path/to/FreeRDP

   # Forward reachability slice from a network entry point (file list only)
   xerj graph reachable nego_recv --prefix freerdp --files

   # Reverse impact slice from a dangerous sink to candidate entry points
   xerj graph impact Stream_Write --prefix freerdp --depth 8

   # 1-hop direct callers / callees
   xerj graph callers nego_send_negotiation_request --prefix freerdp
   xerj graph callees nego_recv --prefix freerdp --no-indirect --json
   ```

3. **Read-only MCP tool (`xerj_call_graph`)**
   - Included in `READ_ONLY_TOOLS` for `xerj mcp --http`.
   - Supports `mode` (`reachable`/`slice`, `impact`, `callers`, `callees`),
     `files_only: true`, `depth`, `max_nodes`, `include_indirect`, `prefix`/`index`,
     `max_tokens`, and automatic staleness checks.

## LooM Configuration Snippet (`~/.loom/config.toml`)

Start the read-only HTTP MCP bridge alongside your local XERJ node:

```sh
export XERJ_MCP_TOKEN="$(openssl rand -hex 32)"
export XERJ_DISABLE_FEEDBACK=true
xerj --data-dir ~/xerj-data &
xerj mcp --http &
```

Wire only the 4 compact, read-only code-navigation tools into LooM (so agents
stay focused without 20+ extra schemas):

```toml
[network]
allow_private = ["127.0.0.1:9330"]

[mcp.servers.xerj]
url = "http://127.0.0.1:9330/mcp"
headers = { Authorization = "env:XERJ_MCP_TOKEN" }
hosts = ["127.0.0.1:9330"]
tools = ["xerj_call_graph", "xerj_def", "xerj_references", "xerj_search"]
roles = ["researcher", "scout", "judge"]
read_only = true
```

## Prompt Guidance for LooM Packs (`packs/vr/harness.md`)

Add this short paragraph to `packs/vr/harness.md` (and optionally a 2-line
slicing note to `packs/vr/roles/researcher.md`):

```markdown
**Code-graph slicing (source-available / OSS targets only).** When local source
is indexed and `xerj_call_graph` (or `xerj graph`) is available, use
`reachable` with `files_only: true` from an entry point — or `impact` backwards
from a sink — to scope each experiment to a bounded file slice before reading
files or delegating to scouts. Skip graph tools on black-box, closed-source, or
live-only targets without source (use `bin_xrefs`/`bin_decompile` for binaries
or captured HTTP traffic for live services). Static call-graph edges are leads,
not execution validation.
```
