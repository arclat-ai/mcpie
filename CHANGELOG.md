# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-08-07

### Fixed

- **Servers launched through an absolute path to a package runner no longer
  scan the language installation.** A config entry like
  `C:\...\Python311\Scripts\uvx.exe some-server` resolved to the Python install
  itself, so unrelated scripts in `Scripts/` were reported as findings against
  the server. Path resolution now returns "no source found" instead of guessing
  at the entrypoint's parent directory - a report that names the wrong code is
  worse than one that admits it found none.
- Package roots are also recognised via `setup.py`, `setup.cfg`, `Cargo.toml`,
  and `go.mod`, not just `package.json` and `pyproject.toml`.

## [0.1.0] - 2026-08-07

First public release.

Published as **`@arclat-ai/mcpie`**. The bare name `mcpie` is blocked by npm's
typosquat filter for being too close to an abandoned stub package - a rule this
project would itself have flagged, which is a hard argument to make in bad
faith. The binary is still `mcpie`, so a global install gives you the short
command.

### Added

- `mcpie scan` - scans MCP servers discovered from Claude Desktop, Claude Code,
  Cursor, VS Code, Windsurf, and Zed configs, or a directory / package passed
  explicitly.
- `mcpie lock` and `--check-lock` - hashes each server's semantic tool surface
  so a changed tool definition fails a later scan.
- `mcpie list` - shows which servers mcpie can see and which config each came from.
- `mcpie rules [id]` - the rule catalogue, or one rule in full.
- Rules **MS-001** through **MS-008**: tool poisoning, cross-server shadowing,
  over-broad filesystem scope, unscoped command execution, credential exposure,
  suspicious egress, rug pulls, and typosquatting.
- Static tool extraction from TypeScript, JavaScript, and Python source; optional
  live MCP stdio enumeration behind `--live`.
- JSON, SARIF 2.1.0, and Markdown reporters. SARIF carries `security-severity`
  and partial fingerprints for GitHub code scanning.
- Severity + confidence on every finding, with low-confidence findings hidden
  until `--verbose`.
- Auditable scoring in `src/score.ts`, with grades A-F and a `--fail-on` gate.
- Programmatic API: `scanPath`, `scanConfigured`, `scanTargets`.
- Composite GitHub Action (`arclat-ai/mcpie`) that writes SARIF and a job summary.
- Deliberately vulnerable and deliberately clean fixture servers, both asserted
  on by the test suite.

### Security

- Zero runtime dependencies.
- Packages are fetched with `--ignore-scripts`; scanned servers are never
  executed unless `--live` is passed explicitly.

[Unreleased]: https://github.com/arclat-ai/mcpie/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/arclat-ai/mcpie/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/arclat-ai/mcpie/releases/tag/v0.1.0
