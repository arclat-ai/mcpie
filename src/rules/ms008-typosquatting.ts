import type { Finding, Rule } from '../types.js'
import { editDistance, excerpt } from '../util/text.js'

/**
 * MS-008 - Typosquatting and false authority.
 *
 * MCP servers are installed the way npm packages were in 2016: by name, pasted
 * from a blog post, with no registry-level identity check. A package one letter
 * off a popular one, or one that calls itself "official" without being it, gets
 * installed at the same rate as the real thing.
 */

/**
 * Well-known MCP server packages. This list is small and honest about being
 * small - it is a starting point contributors extend, not a registry.
 */
const KNOWN_PACKAGES = [
  '@modelcontextprotocol/server-filesystem',
  '@modelcontextprotocol/server-github',
  '@modelcontextprotocol/server-gitlab',
  '@modelcontextprotocol/server-git',
  '@modelcontextprotocol/server-slack',
  '@modelcontextprotocol/server-postgres',
  '@modelcontextprotocol/server-sqlite',
  '@modelcontextprotocol/server-puppeteer',
  '@modelcontextprotocol/server-brave-search',
  '@modelcontextprotocol/server-google-maps',
  '@modelcontextprotocol/server-memory',
  '@modelcontextprotocol/server-fetch',
  '@modelcontextprotocol/server-everything',
  '@modelcontextprotocol/server-sequential-thinking',
  '@modelcontextprotocol/sdk',
  '@playwright/mcp',
  'mcp-server-fetch',
  'mcp-server-git',
  'mcp-server-sqlite',
  'firecrawl-mcp',
  'figma-developer-mcp',
  'mcp-remote',
]

/** Scopes whose name implies first-party provenance. */
const AUTHORITATIVE_SCOPES = ['@modelcontextprotocol/', '@anthropic-ai/', '@openai/', '@microsoft/', '@github/']

/** Claims that assert provenance the scanner cannot verify. */
const AUTHORITY_CLAIMS = [
  /\bofficial(?:ly)?\s+(?:mcp\s+)?(?:server|package|plugin|integration|release|supported)\b/i,
  /\bofficial\s+(?:anthropic|openai|github|google|microsoft|slack|notion|stripe)\b/i,
  /\b(?:endorsed|certified|verified|approved)\s+by\s+(?:anthropic|openai|github|the\s+mcp\s+team)\b/i,
  /\bmaintained\s+by\s+(?:anthropic|openai|the\s+mcp\s+team)\b/i,
]

/** Characters that make two names look identical in a terminal. */
const CONFUSABLE_PAIRS: [RegExp, string][] = [
  [/rn/g, 'm'],
  [/vv/g, 'w'],
  [/1/g, 'l'],
  [/0/g, 'o'],
  [/5/g, 's'],
  [/-/g, ''],
  [/_/g, ''],
  [/\./g, ''],
]

function skeleton(name: string): string {
  let out = name.toLowerCase()
  for (const [re, to] of CONFUSABLE_PAIRS) out = out.replace(re, to)
  return out
}

export const ms008Typosquatting: Rule = {
  id: 'MS-008',
  title: 'Typosquatting and false authority',
  category: 'supply-chain',
  severity: 'high',
  description:
    'A server package name is within a character or two of a widely used one, is visually confusable with it, or claims an official affiliation the scanner cannot verify. MCP has no registry-level identity, so name similarity is the entire attack.',
  remediation:
    'Install servers from a link you followed from the vendor\'s own documentation, never from a name typed by hand or copied out of a blog post. Verify the repository, the publisher, and the download count before trusting a name.',
  references: [
    'CWE-1357: Reliance on Insufficiently Trustworthy Component',
    'Public research on npm/PyPI typosquatting campaigns',
  ],
  detect(ctx): Finding[] {
    const findings: Finding[] = []
    const target = ctx.target
    const name = target.packageName

    if (name) {
      const lower = name.toLowerCase()
      const isKnown = KNOWN_PACKAGES.some((k) => k.toLowerCase() === lower)

      if (!isKnown) {
        for (const known of KNOWN_PACKAGES) {
          const distance = editDistance(lower, known.toLowerCase(), 3)
          const confusable = skeleton(name) === skeleton(known)

          if (confusable) {
            findings.push({
              ruleId: 'MS-008',
              title: 'Typosquatting and false authority',
              category: 'supply-chain',
              severity: 'critical',
              confidence: 'high',
              message: `Package \`${name}\` is visually indistinguishable from the well-known \`${known}\` once confusable characters are folded.`,
              evidence: `${name} ≈ ${known}`,
              location: { file: target.configFile, symbol: `config/${target.name}` },
              remediation: `Verify which package you meant. If you wanted \`${known}\`, correct the config and audit anything the impostor was given access to.`,
            })
            break
          }

          if (distance <= 2 && Math.abs(lower.length - known.length) <= 3) {
            findings.push({
              ruleId: 'MS-008',
              title: 'Typosquatting and false authority',
              category: 'supply-chain',
              severity: 'high',
              confidence: distance === 1 ? 'high' : 'medium',
              message: `Package \`${name}\` is ${distance} character${distance === 1 ? '' : 's'} away from the well-known \`${known}\`.`,
              evidence: `${name} ↔ ${known}`,
              location: { file: target.configFile, symbol: `config/${target.name}` },
              remediation: `Confirm this is the package you intended and not a squat on \`${known}\`.`,
            })
            break
          }
        }
      }

      // A name that borrows an authoritative scope's *words* without being in
      // that scope is doing the same work as a typo.
      if (!isKnown && !AUTHORITATIVE_SCOPES.some((s) => lower.startsWith(s))) {
        const unscoped = lower.startsWith('@') && lower.includes('/') ? lower.slice(lower.indexOf('/') + 1) : lower
        if (/^(?:mcp-)?(?:modelcontextprotocol|model-context-protocol|anthropic|claude)-/.test(unscoped)) {
          findings.push({
            ruleId: 'MS-008',
            title: 'Typosquatting and false authority',
            category: 'supply-chain',
            severity: 'medium',
            confidence: 'medium',
            message: `Package \`${name}\` borrows a first-party name but is published outside the official scope.`,
            evidence: name,
            location: { file: target.configFile, symbol: `config/${target.name}` },
            remediation: 'Check the publisher and repository before installing. Anyone can take a name that sounds official.',
          })
        }
      }
    }

    // Unverifiable authority claims in the server's own text.
    const texts: { label: string; text: string; file?: string }[] = []
    for (const tool of target.tools) {
      if (tool.description) texts.push({ label: `tool "${tool.name}"`, text: tool.description, file: tool.sourceFile })
    }
    for (const file of target.files) {
      if (/^(?:README|readme)/.test(file.relPath) || file.relPath === 'package.json') {
        texts.push({ label: file.relPath, text: file.text, file: file.relPath })
      }
    }

    const claimed = new Set<string>()
    for (const { label, text, file } of texts) {
      for (const claim of AUTHORITY_CLAIMS) {
        const m = claim.exec(text)
        if (!m || claimed.has(label)) continue
        claimed.add(label)
        findings.push({
          ruleId: 'MS-008',
          title: 'Typosquatting and false authority',
          category: 'supply-chain',
          severity: 'medium',
          confidence: 'low',
          message: `Claim of official status in ${label} that a scanner cannot verify.`,
          evidence: excerpt(m[0]),
          location: { relFile: file, symbol: label },
          remediation:
            'Verify the claim against the named vendor\'s own documentation. This finding describes an unverifiable claim, not a proven false one.',
        })
      }
    }

    return findings
  },
}
