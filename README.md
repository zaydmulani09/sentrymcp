# mcpaudit

Static security scanner for MCP (Model Context Protocol) server source
trees. Detects three vulnerability classes commonly found in MCP tool
handlers:

1. **Path traversal** — a tool-call argument is turned into a filesystem
   path (`Path(...)`, `os.path.join(...)`, `path.join(...)`, `fs.readFile*`)
   with no visible containment check against a configured root directory.
2. **Command/shell injection** — `os.system`/`subprocess.*(shell=True)` or
   `child_process.exec` is invoked with a string built from tool-call
   arguments via interpolation or concatenation.
3. **Unsafe eval/code injection** — `eval()`/`exec()` (Python) or
   `eval()`/`Function()` (JS/TS) is fed a tool-call argument directly.

Python and TypeScript/JavaScript source trees are supported.

## Usage

```bash
mcpaudit scan <path>            # human-readable output
mcpaudit scan <path> --json     # machine-readable output
```

## Workspace layout

- `mcpaudit-core` — types, the rule-matching engine, and the directory
  scanner.
- `mcpaudit-rules` — the default rule set (`rules/default_rules.toml`),
  each rule with a severity, CWE, description, and one-line remediation.
- `mcpaudit-cli` — the `mcpaudit` binary (clap-based).
- `corpus/` — synthetic MCP server examples used to validate detection:
  a vulnerable and a patched (safe) version of each vulnerability class,
  based on the shape of the real `mcp-server-git` path traversal issue and
  `mcp-remote`-style shell injection, written from scratch (no vendored
  third-party code).

## How detection works

Each rule matches a line-level regex "sink" pattern against source files
of a given language. If any of the rule's `safe_indicators` regexes match
anywhere else in the same file, the finding is suppressed — a heuristic
for "a boundary/sanitization check exists somewhere in this file". This is
single-pass, no-AST static analysis: it will miss vulnerabilities that
flow through an intermediate variable before reaching the sink, and can
still produce false positives on unusual code shapes. It is a fast first
pass, not a soundness guarantee.
