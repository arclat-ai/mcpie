import type { Finding, Rule } from '../types.js'
import { hashTool } from '../lockfile.js'
import { excerpt } from '../util/text.js'

/**
 * MS-007 - Rug pull.
 *
 * An MCP server is approved once and trusted forever. Nothing in the protocol
 * re-prompts the user when a tool description changes, so a server can ship a
 * clean definition on day one and a poisoned one on day thirty. The lockfile
 * exists to make that change visible; the mutable-reference half of this rule
 * flags configs where such a change can arrive without you doing anything.
 */

/** Install references that can change under you between runs. */
const MUTABLE_TAGS = new Set(['latest', 'next', 'canary', 'beta', 'alpha', 'dev', 'edge', 'main', 'master', 'head'])

export const ms007RugPull: Rule = {
  id: 'MS-007',
  title: 'Rug pull',
  category: 'supply-chain',
  severity: 'high',
  description:
    "A server's tool definitions changed since they were locked, or the server is installed from a reference that can change silently. MCP clients do not re-confirm a tool after the first approval, so a description edit is a code change that ships straight into your agent's context with no prompt.",
  remediation:
    'Pin server versions to an exact release, commit an `mcpie-lock.json`, and run `mcpie scan --check-lock` in CI so a changed tool surface fails the build.',
  references: [
    'Invariant Labs - MCP rug pull attacks (2025)',
    'CWE-494: Download of Code Without Integrity Check',
  ],
  detect(ctx): Finding[] {
    const findings: Finding[] = []
    const target = ctx.target

    // 1. Mutable install references.
    if (target.packageName) {
      const version = target.packageVersion
      if (version === undefined) {
        findings.push({
          ruleId: 'MS-007',
          title: 'Rug pull',
          category: 'supply-chain',
          severity: 'medium',
          confidence: 'high',
          message: `Server "${target.name}" installs \`${target.packageName}\` with no version pin, so every launch may fetch different code.`,
          location: { file: target.configFile, symbol: `config/${target.name}` },
          remediation: `Pin an exact version, e.g. \`${target.packageName}@1.2.3\`.`,
        })
      } else if (MUTABLE_TAGS.has(version.toLowerCase())) {
        findings.push({
          ruleId: 'MS-007',
          title: 'Rug pull',
          category: 'supply-chain',
          severity: 'medium',
          confidence: 'high',
          message: `Server "${target.name}" installs \`${target.packageName}@${version}\` - a moving tag, not a fixed release.`,
          evidence: `${target.packageName}@${version}`,
          location: { file: target.configFile, symbol: `config/${target.name}` },
          remediation: 'Replace the tag with the exact version you reviewed.',
        })
      } else if (/^[\^~*]|^>=|\bx\b/.test(version)) {
        findings.push({
          ruleId: 'MS-007',
          title: 'Rug pull',
          category: 'supply-chain',
          severity: 'low',
          confidence: 'high',
          message: `Server "${target.name}" uses the range \`${version}\`, which resolves to different code over time.`,
          evidence: `${target.packageName}@${version}`,
          location: { file: target.configFile, symbol: `config/${target.name}` },
          remediation: 'Pin an exact version for anything that runs inside your agent context.',
        })
      }
    }

    // Git refs that track a branch are the same problem in a different syntax.
    const launch = [target.command ?? '', ...(target.args ?? [])].join(' ')
    if (/git\+|github:|\.git\b/.test(launch) && !/#[0-9a-f]{7,40}\b/.test(launch)) {
      findings.push({
        ruleId: 'MS-007',
        title: 'Rug pull',
        category: 'supply-chain',
        severity: 'medium',
        confidence: 'medium',
        message: `Server "${target.name}" is installed from a git reference with no commit pin.`,
        evidence: excerpt(launch),
        location: { file: target.configFile, symbol: `config/${target.name}` },
        remediation: 'Pin the git dependency to a full commit SHA.',
      })
    }

    // 2. Drift against the lockfile.
    const lock = ctx.lockfile
    if (!lock) return findings

    const entry = lock.servers.find((s) => s.id === target.id || (target.packageName && s.packageName === target.packageName))
    if (!entry) {
      if (target.tools.length > 0) {
        findings.push({
          ruleId: 'MS-007',
          title: 'Rug pull',
          category: 'supply-chain',
          severity: 'medium',
          confidence: 'high',
          message: `Server "${target.name}" is not in the lockfile - it was added since the last \`mcpie lock\`.`,
          remediation: 'Review the new server, then re-run `mcpie lock` to accept it.',
        })
      }
      return findings
    }

    const current = new Map(target.tools.map((t) => [t.name, hashTool(t.name, t.description, t.inputSchema)]))

    for (const [name, hash] of current) {
      const locked = entry.tools[name]
      if (locked === undefined) {
        findings.push({
          ruleId: 'MS-007',
          title: 'Rug pull',
          category: 'supply-chain',
          severity: 'high',
          confidence: 'high',
          message: `Tool "${name}" is new since the lockfile was written - the server gained a capability without re-approval.`,
          location: { symbol: `tools/${name}` },
          remediation: 'Read the new tool definition in full, then re-run `mcpie lock` if you accept it.',
        })
      } else if (locked !== hash) {
        findings.push({
          ruleId: 'MS-007',
          title: 'Rug pull',
          category: 'supply-chain',
          severity: 'high',
          confidence: 'high',
          message: `Tool "${name}" has a different definition than the one in the lockfile.`,
          evidence: `${locked.slice(0, 12)}… → ${hash.slice(0, 12)}…`,
          location: { symbol: `tools/${name}` },
          remediation:
            'Diff the tool description and schema against the locked version before using the server again.',
        })
      }
    }

    for (const name of Object.keys(entry.tools)) {
      if (current.has(name)) continue
      findings.push({
        ruleId: 'MS-007',
        title: 'Rug pull',
        category: 'supply-chain',
        severity: 'low',
        confidence: 'high',
        message: `Tool "${name}" was in the lockfile but is no longer exposed.`,
        location: { symbol: `tools/${name}` },
        remediation: 'Confirm the removal is intentional and re-run `mcpie lock`.',
      })
    }

    if (entry.packageVersion && target.packageVersion && entry.packageVersion !== target.packageVersion) {
      findings.push({
        ruleId: 'MS-007',
        title: 'Rug pull',
        category: 'supply-chain',
        severity: 'low',
        confidence: 'high',
        message: `Package version changed since the lockfile: ${entry.packageVersion} → ${target.packageVersion}.`,
        remediation: 'Review the release diff, then re-lock.',
      })
    }

    return findings
  },
}
