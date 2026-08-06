<!-- Thanks for contributing. Keep this short — the checklist matters more than prose. -->

## What this changes

<!-- One or two sentences. For a new rule: what does an attacker do with this? -->

## Checklist

- [ ] `npm test` passes
- [ ] `npm run typecheck` passes

### If this adds or changes a rule

- [ ] The rule cites a public advisory, CWE, paper, or real incident
- [ ] There is a test proving it **fires**
- [ ] There is a test proving it **stays quiet** on the legitimate version of the pattern
- [ ] The clean fixture (`fixtures/clean-server`) still scans clean
- [ ] Confidence is labelled honestly — `low` if the pattern has ordinary uses
- [ ] Every finding carries an actionable `remediation`
- [ ] `npm run docs:rules` was run and `/rules` is committed

## Related issues

<!-- Closes #123 -->
