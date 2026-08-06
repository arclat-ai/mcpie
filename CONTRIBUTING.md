# Contributing to mcpie

The highest-value contribution is a **new rule**. Everything below is arranged
around making that as fast as possible.

By participating you agree to the [Code of Conduct](./CODE_OF_CONDUCT.md), and
in particular to the two clauses about how we talk about other people's code.

## Setup

```bash
git clone https://github.com/arclat-ai/mcpie
cd mcpie
npm install
npm run build
npm test
```

Node 18.17 or newer. There are no runtime dependencies and there is no build
tooling beyond `tsc` — that is deliberate and we would like to keep it.

```bash
npm run typecheck     # tsc --noEmit over src and test
npm test              # compiles to .tmp-test/ and runs node:test
npm run docs:rules    # regenerate /rules from src/rules (CI checks this)
node dist/cli.js scan ./fixtures/vulnerable-server --verbose
```

## Writing a rule

A rule is a metadata block and a `detect()` function. That is the whole
interface — see [`src/types.ts`](./src/types.ts).

**1. Create `src/rules/ms009-your-rule.ts`:**

```ts
import type { Finding, Rule } from '../types.js'

export const ms009YourRule: Rule = {
  id: 'MS-009',
  title: 'Short noun phrase',
  category: 'prompt-injection',   // or permissions | code | secrets | exfiltration | supply-chain
  severity: 'high',
  description: 'What attack this detects, and why it matters. A paragraph.',
  remediation: 'What a maintainer should actually do about it.',
  references: ['The advisory, paper, or CWE this comes from'],

  detect(ctx): Finding[] {
    // ctx.target      — the server being scanned
    // ctx.allTargets  — every server in this scan (cross-server rules)
    // ctx.lockfile    — the lockfile, when --check-lock was passed
    return []
  },
}
```

**2. Register it** in [`src/rules/index.ts`](./src/rules/index.ts).

**3. Write two tests** in `test/rules.test.ts`:

- one proving it **fires** on the pattern
- one proving it **stays quiet** on the legitimate version of that pattern

The second test is the one we care about most. A scanner everybody mutes has
scanned nothing.

**4. Add a fixture** if the pattern needs real source to demonstrate.
Deliberately vulnerable servers live in
[`fixtures/vulnerable-server/`](./fixtures/vulnerable-server/); the well-behaved
counterpart is [`fixtures/clean-server/`](./fixtures/clean-server/). **Breaking
the clean fixture counts as fixing it** — if your rule fires there, either the
rule is too broad or the fixture was hiding something.

**5. Run `npm run docs:rules`** and commit the generated `/rules` files. CI
fails if they drift.

### What makes a rule mergeable

- **It cites something.** A public advisory, a CWE, a paper, a real incident.
  Rules invented from intuition get rejected, however plausible.
- **It labels confidence honestly.** If the pattern has legitimate uses, the
  finding is `medium` or `low` confidence and says why. Do not inflate
  confidence to make a rule feel important — low-confidence findings are hidden
  by default, which is exactly what they are for.
- **It describes a pattern, not a person.** "Passes tool input to a shell", not
  "backdoors your machine".
- **It says what to do.** Every finding carries a `remediation` a maintainer can
  act on without reading our source.
- **It is bounded.** One finding per sink per file. Ten instances of one problem
  is one problem.

## Other contributions

**False positives** are bugs and we want them. Open an issue with the source
that tripped the rule — a reduced snippet is ideal, a link to the repo is fine.

**False negatives** are rule gaps. An issue is welcome; a rule PR is better.

**Known-package list.** MS-008 compares names against a small list in
[`src/rules/ms008-typosquatting.ts`](./src/rules/ms008-typosquatting.ts). It is
small and honest about being small. Adding well-known servers to it is a real,
mergeable contribution.

**Config discovery.** If your MCP client keeps its servers somewhere mcpie does
not look, add it to [`src/discovery.ts`](./src/discovery.ts) with a test. A
scanner that misses your config finds nothing.

## Pull requests

- Branch from `main`, one logical change per PR.
- `npm test` and `npm run typecheck` pass.
- Commit messages in the imperative: "add MS-009 for unauthenticated SSE".
- Describe what an attacker does with the thing you found. If it does not fit in
  a sentence, that is worth knowing before we merge it.

## Reporting a vulnerability

In mcpie itself, or in a server mcpie found something in: see
[SECURITY.md](./SECURITY.md). Not a public issue.

## License

Contributions are licensed under Apache-2.0, matching the project. You retain
copyright in your contributions.
