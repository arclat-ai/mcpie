# Security policy

## Reporting a vulnerability in mcpie

Email **security@arclat.com**, or open a [private security advisory](https://github.com/arclat-ai/mcpie/security/advisories/new)
on GitHub. Please do not open a public issue for a vulnerability.

Include what you have: the version, what you ran, what happened, and a
reproduction if you have one. A rough report today beats a polished one next
month.

**What to expect**

| | |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment | within 7 days |
| Fix or mitigation plan | within 30 days for high and critical |
| Credit | yours by default — tell us if you would rather not be named |

We will keep you updated while we work, and we will tell you before we publish.

### What counts

The parts of mcpie an attacker can reach with a hostile input:

- **Code execution while scanning.** mcpie reads source; it must never run it.
  A crafted server directory or package that gets mcpie to execute anything is
  our most serious bug class.
- **Path escape.** A scan target that reads files outside the directory it was
  pointed at.
- **Package fetching.** `mcpie` installs packages with `--ignore-scripts`.
  Anything that bypasses that is a vulnerability.
- **Report injection.** Findings that let attacker-controlled text forge output,
  corrupt SARIF, or execute in a viewer.
- **Denial of service** through a crafted input that hangs or exhausts memory —
  the file walker is bounded and should stay that way.

### What does not count

- Findings that mcpie misses. False negatives are a rule gap: open a normal
  issue or, better, a rule PR.
- False positives. Same — a normal issue, ideally with the source that tripped it.
- Results from `--live`, which runs the server you pointed it at. That is
  documented, opt-in, and off by default precisely because it is dangerous.

## Reporting a vulnerability found *by* mcpie, in someone else's server

mcpie exists to find these, so here is the standard we hold ourselves to and
ask contributors to follow.

1. **Tell the maintainer first**, privately. Use their `SECURITY.md`, their
   security advisory form, or a private email. Not an issue, not a tweet.
2. **Give them 14 days** before publishing anything, and longer if they are
   engaging and need it. Extend for a maintainer who is working on it; publish
   sooner only if the flaw is being actively exploited.
3. **Describe the pattern, never the intent.** A finding says a server *enables*
   an attack. It does not say the author *meant* it. We have no way to know that
   and neither do you.
4. **Do not test against other people's data or infrastructure.** Static
   analysis and your own machine only.

If you want help with a disclosure — drafting it, finding the right contact,
or coordinating a date — email security@arclat.com and we will help.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x | ✅ |

Pre-1.0, security fixes land on the latest minor. Pin an exact version in CI
and update deliberately.

## Our own supply chain

- **Zero runtime dependencies.** `npx @arclat-ai/mcpie` installs one package. A security
  tool with a dependency tree is arguing against itself.
- **Published with npm provenance**, from a tagged release built in a public
  GitHub Actions run you can inspect.
- **`--ignore-scripts` on every fetch.** mcpie never runs install scripts from
  a package it is analysing.
- **The scanner never executes a scanned server** unless you pass `--live`.
