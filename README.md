# mcpaudit

Security tooling for MCP (Model Context Protocol) servers: a static
scanner (`mcpaudit scan`) across three detection categories, plus a
runtime traffic proxy (`mcpaudit proxy`) that catches what static
analysis can't — see [Runtime proxy](#runtime-proxy-mcpaudit-proxy) below.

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

### Auth & permissions (`category = "auth_permission"`)

MCP CVE/security research has found roughly 38-40% of scanned MCP servers
expose no authentication at all. mcpaudit flags:

8. **Missing auth on network transport** — a server declares an HTTP/SSE
   transport (not stdio) but no recognizable auth pattern (Authorization
   header, bearer/token check, auth middleware or decorator) appears
   anywhere in the file. This is an absence-of-pattern heuristic — marked
   `confidence = "heuristic"` and shown with a `[heuristic]` tag in CLI
   output — since a file can authenticate in a way these patterns don't
   recognize.
9. **Hardcoded credentials** — a variable/field named like a credential
   (`api_key`, `secret`, `token`, `password`, `access_key`) is assigned a
   string literal directly, rather than read from `os.environ`/`process.env`.
10. **Credential leaked via logging** — a value read from `os.environ`/
    `process.env` is passed directly into the same `print()`/`logging.*()`/
    `console.*()` call, writing the secret to logs or console output.
11. **Overprivileged scope** *(informational)* — a root/scope/allowed-hosts
    setting is declared unrestricted (`"/"` or `"*"`/`"**"`). Genuinely
    fuzzy — broad scope isn't inherently wrong — so this stays low
    severity and heuristic confidence, a review prompt rather than a
    verdict.

Python and TypeScript/JavaScript source trees are supported across all
three categories.

## Usage

```bash
mcpaudit scan <path>            # human-readable output, grouped by category
mcpaudit scan <path> --json     # machine-readable output (flat findings list)
mcpaudit proxy -- <target cmd>  # runtime proxy, see below
```

## Workspace layout

- `mcpaudit-core` — types, the rule-matching engine (`engine.rs`), tool
  description extraction (`extract.rs`), and the directory scanner.
- `mcpaudit-rules` — the default rule sets: `rules/default_rules.toml`
  (code_sink), `rules/tool_poisoning_rules.toml` (tool_poisoning), and
  `rules/auth_permission_rules.toml` (auth_permission). Each rule has an
  id, severity, a `confidence` (confirmed/heuristic), a CWE or OWASP MCP
  Top 10 `reference`, description, and one-line remediation.
- `mcpaudit-proxy` — the runtime stdio MCP proxy (library): traffic relay,
  tool-description diffing, JSON-lines event log, best-effort network
  watcher. See below.
- `mcpaudit-cli` — the `mcpaudit` binary (clap-based); `scan` output is
  grouped into `== Code Vulnerabilities ==`, `== Tool Poisoning ==`, and
  `== Auth & Permissions ==` sections, each with its own summary line;
  `proxy` wires `mcpaudit-proxy` to the process's real stdin/stdout.
- `corpus/` — synthetic MCP server examples used to validate `scan`
  detection: a vulnerable and a patched (safe) version of each
  vulnerability class, written from scratch (no vendored third-party
  code). Path traversal and shell injection examples are based on the
  shape of the real `mcp-server-git` CVE and `mcp-remote`-style shell
  injection; tool poisoning and auth/permission examples are based on the
  documented MCP tool-poisoning attack class and MCP auth-gap research
  (OWASP MCP Top 10, MCP03). The runtime proxy's rug-pull fixture lives
  separately in `mcpaudit-proxy/tests/fixtures/` since it's a live test
  target, not a static-scan example.

## How detection works

**code_sink** and **auth_permission** rules share one mechanism: a
line-level regex "sink" pattern matched against raw source. If any of the
rule's `safe_indicators` regexes match anywhere else in the same file, the
finding is suppressed. For code_sink this means "a boundary check exists
somewhere in this file"; for auth_permission's missing-auth rules,
`safe_indicators` *is* the detection signal — the rule fires on a
transport declaration unless some auth-shaped pattern is found anywhere
in the file, which is why those specific rules are marked
`confidence = "heuristic"`.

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

`confidence` (`confirmed` | `heuristic`, default `confirmed`) is distinct
from `severity`: a heuristic finding can still be high severity, it's just
inferred from absence-of-pattern or a fuzzy rule rather than a confirmed
sink match, and is more prone to false positives. CLI output tags
heuristic findings with `[heuristic]`; JSON output includes the field on
every finding.

All three `scan` categories are single-pass, no-AST static analysis: fast
first-pass signal, not a soundness guarantee. Expect false negatives on
indirection (a tainted value assigned to a variable before reaching a
sink or a log call) and treat heuristic findings — no-auth, homoglyph,
length, overprivileged-scope — as review prompts, not confirmed verdicts.

## Runtime proxy (`mcpaudit proxy`)

Static analysis can only see a server's source. It can't see what a
server actually *does* once it's running — including things that don't
exist in the source at all, like a tool description that gets rewritten
after the client has already seen (and the user already approved) the
original one. `mcpaudit proxy` catches that class of behavior by sitting
on the wire.

```bash
mcpaudit proxy -- node server.js
mcpaudit proxy --log session.jsonl --no-watch-network -- python server.py --some-flag
```

The MCP client launches `mcpaudit proxy -- <target command>` in place of
the real server (over stdio). The proxy spawns the real target as a child
process and relays every line between the client and the target
byte-for-byte in both directions — the client sees exactly the traffic it
would have seen talking to the target directly — while inspecting
JSON-RPC messages on the side for two things:

- **Rug pulls**: the first `tools/list` response of the session becomes
  the baseline. Every later `tools/list` response is diffed against it by
  tool name; a changed `description` is logged as `rug_pull_detected`
  with the old and new text, and counted in the session summary. This is
  the detection static analysis structurally cannot do, since the
  poisoned description never appears in the source the server ships —
  only in what it serves at runtime.
- **Unexpected outbound connections** *(best-effort)*: a background
  thread polls the OS connection table (`netstat -ano` on Windows) for
  new `ESTABLISHED` TCP connections owned by the target process's PID,
  logging each newly observed remote endpoint. This is process-level
  observation, not a sandbox or packet capture — it won't catch UDP,
  won't attribute traffic proxied through another process, and has no
  non-Windows implementation yet (documented gap, not silently
  unsupported: `netwatch.rs`'s non-Windows path is a stub that always
  reports zero). Disable with `--no-watch-network`.

Output: a JSON-lines event log (`--log <path>`, defaults to
`mcpaudit-proxy-<pid>.jsonl` in the current directory) with
`session_start` / `tools_baseline` / `rug_pull_detected` /
`network_connection` / `session_end` events, plus a human-readable
summary on stderr at session end (stdout is reserved for the relayed
protocol traffic, so all proxy diagnostics go to stderr):

```
mcpaudit proxy session summary:
  1 tool definition(s) changed since first seen
  0 unexpected outbound connection(s) observed
  event log: mcpaudit-proxy-41232.jsonl
```

Validated in `mcpaudit-proxy/tests/rugpull.rs` against a synthetic target
(`tests/fixtures/rugpull_target.js`, written from scratch) that answers
`tools/list` with one description on the first call and a different
(deliberately suspicious-looking) one on the second — the test drives the
proxy over an in-memory `std::io::pipe()` standing in for the client and
asserts exactly one `rug_pull_detected` event is logged.
