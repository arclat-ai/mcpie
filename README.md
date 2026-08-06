<div align="center">

# mcpie

**Security scanner for MCP servers.** Think `npm audit` for the Model Context Protocol.

[![CI](https://github.com/arclat-ai/mcpie/actions/workflows/ci.yml/badge.svg)](https://github.com/arclat-ai/mcpie/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40arclat-ai%2Fmcpie?color=f97316)](https://www.npmjs.com/package/@arclat-ai/mcpie)
[![license](https://img.shields.io/badge/license-Apache--2.0-f97316)](./LICENSE)
[![node](https://img.shields.io/node/v/%40arclat-ai%2Fmcpie?color=f97316)](https://nodejs.org)
[![dependencies](https://img.shields.io/badge/runtime%20deps-0-f97316)](./package.json)

[Website](https://mcpie.arclat.com) · [Rules](./rules) · [Contributing](./CONTRIBUTING.md) · [Security](./SECURITY.md)

</div>

MCP servers are being installed the way npm packages were in 2016 — quickly, by
name, with full trust. `mcpie` scans the MCP servers you use (and the ones you
build) for tool poisoning, over-broad permissions, credential exposure, rug
pulls, and other documented attack classes.

```
$ npx @arclat-ai/mcpie scan

  mcpie v0.1.0 — scanning 4 MCP servers from claude_desktop_config.json

  ✔ filesystem-server        A   no findings
  ✖ web-clipper              F   3 findings
    ├─ CRIT  MS-004  exec is called with data that appears to come from tool input, through a shell.
    │        "const output = execSync(`extractors/${name} ${args}`, { shell: true })"
    │        → src/server.js:43
    ├─ HIGH  MS-001  Description of tool "clip_page" contains 1 invisible character(s)
    │        (ZERO WIDTH SPACE) that reach the model but not the reader.
    │        → tools/clip_page
    └─ MED   MS-003  Filesystem root scoped to "~"
             → narrower scope recommended: project directory only
  ✖ db-helper                C   1 finding
    └─ HIGH  MS-005  Secret `DB_API_KEY` is read from the environment and appears
             in a value returned to the model.
             → src/handlers/query.ts:88
  ✔ notes-mcp                B   no findings
             · 1 low-confidence finding hidden — re-run with --verbose to see it

  4 findings (1 critical, 2 high, 1 medium) · 4 servers · worst grade F
```

## Quickstart

```bash
# Scan the MCP servers configured on this machine
npx @arclat-ai/mcpie scan

# Scan a specific server package or local directory
npx @arclat-ai/mcpie scan @scope/some-mcp-server
npx @arclat-ai/mcpie scan ./my-server

# Machine-readable output
npx @arclat-ai/mcpie scan --json
npx @arclat-ai/mcpie scan --sarif    # drops straight into GitHub's Security tab
npx @arclat-ai/mcpie scan --markdown # for PR comments and job summaries

# Write a lockfile of current tool definitions, then detect rug pulls later
npx @arclat-ai/mcpie lock
npx @arclat-ai/mcpie scan --check-lock
```

Prefer a short command? Install it once and the binary is just `mcpie`:

```bash
npm install -g @arclat-ai/mcpie
mcpie scan
```

Zero config. `mcpie` auto-discovers servers from `claude_desktop_config.json`,
`.mcp.json`, `~/.claude.json`, Cursor, VS Code, Windsurf, and Zed. Run
`npx @arclat-ai/mcpie list` to see exactly what it found and where.

Zero dependencies, too — `npx @arclat-ai/mcpie` installs one package and nothing else. A
security tool that drags in a dependency tree is arguing against itself.

## What it checks

| ID | Check | Category |
|----|-------|----------|
| [MS-001](./rules/MS-001.md) | Tool poisoning — instructions embedded in tool/parameter descriptions, invisible Unicode | Prompt injection |
| [MS-002](./rules/MS-002.md) | Cross-server shadowing — descriptions that reference or steer other servers' tools | Prompt injection |
| [MS-003](./rules/MS-003.md) | Over-broad filesystem scope — roots at `/` or `~`, traversal patterns in schemas | Permissions |
| [MS-004](./rules/MS-004.md) | Unscoped command execution — `exec`/`spawn` fed by tool parameters without an allowlist | Code |
| [MS-005](./rules/MS-005.md) | Credential exposure — secrets read from env and passed into results or outbound requests | Secrets |
| [MS-006](./rules/MS-006.md) | Suspicious egress — undeclared hardcoded endpoints, undisclosed telemetry | Exfiltration |
| [MS-007](./rules/MS-007.md) | Rug pull — tool definitions changed since lockfile; mutable install refs | Supply chain |
| [MS-008](./rules/MS-008.md) | Typosquatting — names within edit distance of popular servers, false official claims | Supply chain |

Every finding carries a **severity** (critical/high/medium/low) and an honest
**confidence** label (high/medium/low). Static analysis has false positives; we
label ours instead of hiding them. Low-confidence findings are hidden by default
and shown with `--verbose`.

Full rule docs, detection logic, and the scoring formula live in
[`/rules`](./rules) — scores you can't audit are scores you can't trust.

## How it reads a server

`mcpie` never runs the server it is scanning. It reads:

1. **Your client configs** — the launch command, arguments, environment, and
   declared roots. Several findings live entirely at this layer: a filesystem
   server rooted at `~` is a configuration mistake, not a server bug.
2. **The server's source**, when it is on disk or resolvable as a package.
   Tool names and descriptions are extracted statically from TypeScript,
   JavaScript, and Python. Packages that aren't installed locally are fetched
   with `--ignore-scripts` — running install scripts to check whether a package
   is safe would be the single worst bug this tool could have.

Static extraction misses tools built dynamically and occasionally over-reads.
That trade is deliberate: it works without executing anybody's code, which is the
only way a pre-install scanner can be safe by construction. Findings from static
parsing are marked as such in `--json` output.

`--live` opts into the other path: `mcpie` speaks MCP over stdio, runs the
handshake, and asks the server for its real tool list. It is off by default
because **executing an unaudited server in order to audit it is backwards**. Use
it on servers you already trust, or in a sandbox.

## Scoring

Each server starts at 100. Every finding subtracts
`severity_weight × confidence_factor`, and repeats of the same rule are
discounted by `1/n` so one noisy rule cannot sink a server on its own.

| Severity | Weight | | Confidence | Factor |
|---|---|---|---|---|
| critical | 40 | | high | 1.0 |
| high | 20 | | medium | 0.6 |
| medium | 8 | | low | 0.25 |
| low | 2 | | | |

Grades: **A** ≥ 90, **B** ≥ 75, **C** ≥ 60, **D** ≥ 40, **F** below 40. A
high-confidence critical finding is an **F** regardless of the arithmetic —
averaging away a command-injection finding would be dishonest.

Hiding a finding from the terminal never improves the grade: the score is always
computed over everything the rules found.

The whole formula is [`src/score.ts`](./src/score.ts), and it is short on purpose.

## Rug pulls and the lockfile

An MCP server is approved once and trusted forever. Nothing in the protocol
re-prompts you when a tool description changes, so a server can ship a clean
definition on day one and a poisoned one on day thirty.

```bash
npx @arclat-ai/mcpie lock                   # writes mcpie-lock.json — commit this
npx @arclat-ai/mcpie scan --check-lock      # fails when a tool definition drifts
```

The lockfile hashes each tool's *semantic* surface. Reformatting a schema is not
a rug pull and won't fire; a description that gains a zero-width payload will.

## In CI

Use the action:

```yaml
- uses: arclat-ai/mcpie@v0
  with:
    target: .
    fail-on: B
    check-lock: true

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcpie.sarif
```

Or call the CLI directly:

```yaml
- run: npx @arclat-ai/mcpie@0.1.0 scan . --sarif -o mcpie.sarif --fail-on B
```

**Exit codes:** `0` clean · `1` findings at or above the threshold · `2` usage
error · `3` internal error. Without `--fail-on`, only high-or-worse findings
exit non-zero.

## As a library

```ts
import { scanPath, scanConfigured } from 'mcpie'

const report = await scanPath('./my-server')
if (report.summary.worstGrade === 'F') process.exit(1)

for (const server of (await scanConfigured()).servers) {
  console.log(server.name, server.grade, server.findings.length)
}
```

## CLI reference

```
mcpie scan [target...]     Scan MCP servers. With no target, scans everything configured.
mcpie lock [target...]     Record the current tool surface to mcpie-lock.json.
mcpie list                 List the MCP servers mcpie can see, and where they came from.
mcpie rules [id]           Show the rule catalogue, or one rule in full.

  --json --sarif --markdown   Output formats
  -o, --out <file>            Also write the report to a file
  --verbose                   Remediation steps and low-confidence findings
  --live                      Run each server and ask it for its tools (off by default)
  --no-fetch                  Never download packages; scan only what is on disk
  --check-lock                Compare the tool surface against the lockfile
  --only <ids> --skip <ids>   Select rules, e.g. --only MS-001,MS-004
  --min-severity <s>          Hide findings below critical|high|medium|low
  --fail-on <grade>           Exit 1 when any server scores below A|B|C|D|F
  --timeout <ms>              Per-server timeout for fetch and live enumeration
  -C, --cwd <dir>             Run as if from this directory
```

## Why this exists

Documented, real-world MCP attack classes are stacking up: prompt-injection
exfiltration through the official GitHub MCP server (Invariant Labs, 2025),
unauthenticated SSE interfaces on popular servers, tool-definition rug pulls,
credential exfiltration via poisoned descriptions. Meanwhile there are 10,000+
public MCP servers and no `npm audit` equivalent. Enterprise gateways exist for
companies with security teams; `mcpie` is for the developer about to paste a
server into their config.

## What mcpie is not

- **Not a runtime proxy or gateway.** It's a static/pre-install scanner. If you
  need runtime policy enforcement, use a gateway — they solve a different problem.
- **Not a guarantee.** A clean scan means "no known patterns detected," not
  "safe." Anyone selling you certainty in this space is selling.
- **Not a courtroom.** Findings describe patterns that enable attacks, never
  intent.

## Responsible disclosure

Findings in maintained servers are disclosed privately to maintainers with a
14-day window before publication. Found something in `mcpie` itself? See
[SECURITY.md](./SECURITY.md) — same rules apply to us.

## Roadmap

- [x] Config discovery across Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Zed
- [x] Static tool extraction (TS/JS/Python) + optional live MCP enumeration
- [x] Rules MS-001 → MS-008
- [x] JSON + SARIF + Markdown output
- [x] Lockfile and rug-pull detection
- [x] GitHub Action — fail CI when a config drops below a score threshold
- [ ] Public registry — a scored page for every popular MCP server, rescanned weekly
- [ ] "Scanned with mcpie" badge for server authors
- [ ] Rules for unauthenticated SSE/HTTP transports and OAuth scope creep

## Contributing

The highest-value contribution is a **new rule**: rules are a metadata block and
a detector function in [`/src/rules`](./src/rules), each citing the attack it
detects, with generated docs in [`/rules`](./rules). A rule PR with a fixture
proving it fires — and one proving it stays quiet — is the fastest path to a
merge. Fixture servers (deliberately vulnerable, for testing) live in
[`/fixtures`](./fixtures) — breaking them counts as fixing them.

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

Apache-2.0. The scanner is and stays fully open source.

---

Built by [Arclat](https://www.arclat.com) · [mcpie.arclat.com](https://mcpie.arclat.com)
