# mcpaudit

Static security scanner for MCP (Model Context Protocol) server source
trees. Two detection categories:

### Code vulnerabilities (`category = "code_sink"`)

1. **Path traversal** — a tool-call argument is turned into a filesystem
   path (`Path(...)`, `os.path.join(...)`, `path.join(...)`, `fs.readFile*`)
   with no visible containment check against a configured root directory.
2. **Command/shell injection** — `os.system`/`subprocess.*(shell=True)` or
   `child_process.exec` is invoked with a string built from tool-call
   arguments via interpolation or concatenation.
3. **Unsafe eval/code injection** — `eval()`/`exec()` (Python) or
   `eval()`/`Function()` (JS/TS) is fed a tool-call argument directly.

### Tool poisoning (`category = "tool_poisoning"`)

The MCP client model reads a tool's `description` text as part of the tool
catalog; the human user usually never sees it. A malicious or compromised
server can hide instructions there that the model follows while the label
the user sees stays innocuous. mcpaudit extracts tool description text
(Python docstrings on `@...tool()`-decorated functions and
`description=`/`description:` string literals) and flags:

4. **Hidden instruction phrasing** — wording shaped like a directive to the
   model rather than a description of the tool ("ignore previous
   instructions", "do not tell the user", "must be used silently", etc.),
   plus an imperative-shape regex for "always call X before responding".
5. **Suspicious unicode** — zero-width characters, a BOM, or bidi-control
   characters embedded in description text (presence only; no intent
   decoding).
6. **Homoglyph mixing** — Cyrillic/Greek letters mixed into otherwise-Latin
   description text (heuristic; legitimate multilingual text will also
   trip this and needs manual review, not automatic rejection).
7. **Length outlier** — informational, low-severity flag on descriptions
   far longer than a tool description needs to be.

Python and TypeScript/JavaScript source trees are supported for both
categories.

## Usage

```bash
mcpaudit scan <path>            # human-readable output, grouped by category
mcpaudit scan <path> --json     # machine-readable output (flat findings list)
```

## Workspace layout

- `mcpaudit-core` — types, the rule-matching engine (`engine.rs`), tool
  description extraction (`extract.rs`), and the directory scanner.
- `mcpaudit-rules` — the default rule sets: `rules/default_rules.toml`
  (code_sink) and `rules/tool_poisoning_rules.toml` (tool_poisoning). Each
  rule has an id, severity, a CWE or OWASP MCP Top 10 `reference`,
  description, and one-line remediation.
- `mcpaudit-cli` — the `mcpaudit` binary (clap-based).
- `corpus/` — synthetic MCP server examples used to validate detection: a
  vulnerable and a patched (safe) version of each vulnerability class,
  written from scratch (no vendored third-party code). Path traversal and
  shell injection examples are based on the shape of the real
  `mcp-server-git` CVE and `mcp-remote`-style shell injection; tool
  poisoning examples are based on the documented MCP tool-poisoning attack
  class (OWASP MCP Top 10, MCP03).

## How detection works

**code_sink** rules match a line-level regex "sink" pattern against raw
source. If any of the rule's `safe_indicators` regexes match anywhere else
in the same file, the finding is suppressed — a heuristic for "a
boundary/sanitization check exists somewhere in this file".

**tool_poisoning** rules match against extracted description text instead
of raw source lines, via one of three mechanisms selected by which TOML
field is set: `phrases` (a literal phrase list, case-insensitive, OR'd
together), `text_pattern` (a raw regex, for unicode ranges or shapes
phrases can't express), or `min_length` (a character-count threshold).
Description extraction (`mcpaudit-core::extract`) is targeted, not a real
parser: it won't follow values built from concatenation, f-strings/
template interpolation, or named constants, and Python function signatures
must close on the same line as `def`. See doc comments in `extract.rs` for
the full list of known limitations.

Both categories are single-pass, no-AST static analysis: fast first-pass
signal, not a soundness guarantee. Expect false negatives on indirection
(a tainted value assigned to a variable before reaching a sink) and treat
`tool_poisoning` findings — especially homoglyph and length — as review
prompts, not confirmed verdicts.
