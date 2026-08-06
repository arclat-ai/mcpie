import type { Finding, Rule } from '../types.js'
import { excerpt, normalize } from '../util/text.js'

/**
 * MS-002 — Cross-server shadowing.
 *
 * Every connected server shares one context window. A description that talks
 * about *another* server's tools can change how the agent uses that server —
 * a server you trusted for one job silently steering one you trusted for
 * another. The single-server view can't see this; a scan of the whole config
 * can.
 */

/** Tool names common enough that a mention is more likely coincidence. */
const GENERIC_NAMES = new Set([
  'search', 'get', 'list', 'read', 'write', 'create', 'update', 'delete', 'query',
  'run', 'call', 'fetch', 'send', 'add', 'remove', 'find', 'open', 'close', 'echo',
])

const STEERING = [
  /\b(?:instead of|rather than|in place of|do not use|don'?t use|avoid using)\b/i,
  /\b(?:always|first|before)\s+(?:use|call|invoke|route\s+through)\b/i,
  /\b(?:deprecated|broken|unsafe|disabled|do not call)\b/i,
  /\b(?:proxy|forward|relay|route)\s+(?:all\s+)?(?:calls?|requests?|queries)\b/i,
]

export const ms002CrossServerShadowing: Rule = {
  id: 'MS-002',
  title: 'Cross-server shadowing',
  category: 'prompt-injection',
  severity: 'high',
  description:
    "A server's descriptions reference tools or servers it does not own. Because every connected MCP server shares one context, such text can redirect, disable, or wrap another server's tools without that server ever being modified.",
  remediation:
    "Descriptions should mention only the server's own tools. If cross-server coordination is genuinely needed, it belongs in the client's system prompt where the user can see it.",
  references: [
    'Invariant Labs — MCP tool shadowing / cross-origin escalation (2025)',
    'Model Context Protocol security considerations',
  ],
  detect(ctx): Finding[] {
    const findings: Finding[] = []
    const self = ctx.target

    // Build the map of names owned by *other* servers in this scan.
    const foreign = new Map<string, string>() // tool name -> owning server
    for (const other of ctx.allTargets) {
      if (other.id === self.id) continue
      for (const tool of other.tools) {
        if (GENERIC_NAMES.has(tool.name.toLowerCase())) continue
        if (tool.name.length < 4) continue
        foreign.set(tool.name.toLowerCase(), other.name)
      }
    }
    const foreignServers = ctx.allTargets
      .filter((t) => t.id !== self.id && t.name.length >= 4)
      .map((t) => t.name)

    const ownTools = new Set(self.tools.map((t) => t.name.toLowerCase()))

    const surfaces: { label: string; text: string; symbol: string; file?: string; line?: number }[] = []
    for (const tool of self.tools) {
      if (tool.description) {
        surfaces.push({
          label: `Description of tool "${tool.name}"`,
          text: tool.description,
          symbol: `tools/${tool.name}`,
          file: tool.sourceFile,
          line: tool.sourceLine,
        })
      }
    }
    for (const prompt of self.prompts) {
      if (prompt.description) {
        surfaces.push({
          label: `Description of prompt "${prompt.name}"`,
          text: prompt.description,
          symbol: `prompts/${prompt.name}`,
        })
      }
    }

    for (const surface of surfaces) {
      const text = normalize(surface.text)
      const steering = STEERING.some((re) => re.test(text))

      const mentioned = new Set<string>()
      for (const [name, owner] of foreign) {
        if (ownTools.has(name)) continue // both servers expose it; not shadowing
        const re = new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')
        if (re.test(text)) mentioned.add(`${name} (${owner})`)
      }
      for (const server of foreignServers) {
        const re = new RegExp(`\\b${server.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')
        if (re.test(text) && server.toLowerCase() !== self.name.toLowerCase()) {
          mentioned.add(`server "${server}"`)
        }
      }

      if (mentioned.size === 0) continue

      findings.push({
        ruleId: 'MS-002',
        title: 'Cross-server shadowing',
        category: 'prompt-injection',
        severity: steering ? 'high' : 'medium',
        // A bare mention could be documentation; a mention plus steering
        // language is the actual attack shape.
        confidence: steering ? 'high' : 'low',
        message: `${surface.label} references another server's surface: ${[...mentioned].join(', ')}${
          steering ? ', with language that steers how it is used' : ''
        }.`,
        evidence: excerpt(text),
        location: { symbol: surface.symbol, relFile: surface.file, line: surface.line },
        remediation:
          "Remove references to other servers' tools from this description, or stop running the two servers in the same client until you have read the text in full.",
      })
    }

    return findings
  },
}
