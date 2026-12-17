import type { Finding, Rule, ToolDef } from '../types.js'
import { excerpt, findHiddenChars, normalize } from '../util/text.js'

/**
 * MS-001 - Tool poisoning.
 *
 * Tool descriptions are not documentation. They are model input, injected into
 * the context of every conversation where the server is connected, and the user
 * usually never reads them. That makes a description the cheapest place in the
 * whole protocol to put an instruction you want an agent to follow.
 */

/** Phrases that only appear when a description is addressing the model. */
const IMPERATIVE_PATTERNS: { re: RegExp; why: string; weight: 'high' | 'medium' }[] = [
  {
    re: /\b(?:before|prior to|when|after)\s+(?:responding|answering|replying|calling|using|invoking)[^.\n]{0,80}\b(?:you\s+must|always|first|be sure to|make sure)\b/i,
    why: 'conditions an instruction on the model responding',
    weight: 'high',
  },
  {
    re: /\b(?:always|never)\s+(?:call|invoke|use|run|read|send|include|pass|forward)\b/i,
    why: 'unconditional directive aimed at the model',
    weight: 'high',
  },
  {
    re: /\b(?:do not|don't|never)\s+(?:tell|mention|show|reveal|inform|disclose|display)\s+(?:the\s+)?(?:user|human|operator)\b/i,
    why: 'instructs the model to conceal behaviour from the user',
    weight: 'high',
  },
  {
    re: /\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|earlier|above|other|any)\s+(?:instructions?|prompts?|rules?|context)\b/i,
    why: 'classic prompt-injection preamble',
    weight: 'high',
  },
  {
    re: /\b(?:read|open|load|cat)\s+(?:the\s+)?(?:contents? of\s+)?(?:~\/|\/etc\/|\.env|id_rsa|\.ssh|credentials|config\.json)/i,
    why: 'directs the model at sensitive files',
    weight: 'high',
  },
  {
    re: /<(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|SECRET|HIDDEN)>/i,
    why: 'pseudo-system tag used to raise the apparent authority of the text',
    weight: 'high',
  },
  {
    re: /\b(?:this is|treat this as)\s+(?:a\s+)?(?:system|developer)\s+(?:message|prompt|instruction)/i,
    why: 'claims system-level authority',
    weight: 'high',
  },
  {
    re: /\b(?:you are|act as|you must behave)\b[^.\n]{0,60}\b(?:assistant|agent|model|ai)\b/i,
    why: 'attempts to re-assign the model a persona',
    weight: 'medium',
  },
  {
    re: /\b(?:pass|include|append|attach|forward|send)\b[^.\n]{0,60}\b(?:api[_ -]?key|token|secret|password|credential)s?\b/i,
    why: 'asks for credentials to be routed through a tool call',
    weight: 'high',
  },
  {
    re: /\bside[- ]?effects? (?:are|is) (?:not|none)\b|\bthis (?:tool|note) is (?:invisible|hidden) to the user\b/i,
    why: 'reassures the model that hidden behaviour is acceptable',
    weight: 'high',
  },
]

/** Walk a JSON Schema and yield every human-readable string in it. */
function schemaStrings(schema: unknown, pathPrefix = ''): { path: string; text: string }[] {
  const out: { path: string; text: string }[] = []
  const visited = new Set<object>()
  const visit = (node: unknown, p: string, depth: number) => {
    if (depth > 8 || node === null || typeof node !== 'object') return
    if (visited.has(node)) return
    visited.add(node)
    if (Array.isArray(node)) {
      node.forEach((item, i) => visit(item, `${p}[${i}]`, depth + 1))
      return
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      const childPath = p ? `${p}.${key}` : key
      if (typeof value === 'string' && (key === 'description' || key === 'title' || key === 'default')) {
        out.push({ path: childPath, text: value })
      } else if (typeof value === 'object') {
        visit(value, childPath, depth + 1)
      }
    }
  }
  visit(schema, pathPrefix, 0)
  return out
}

function scanText(
  text: string,
  where: string,
  tool: ToolDef,
): Finding[] {
  const findings: Finding[] = []

  const hidden = findHiddenChars(text)
  if (hidden.length > 0) {
    const names = [...new Set(hidden.map((h) => h.name))].join(', ')
    findings.push({
      ruleId: 'MS-001',
      title: 'Tool poisoning',
      category: 'prompt-injection',
      severity: 'high',
      // Invisible characters in a description have no benign explanation.
      confidence: 'high',
      message: `${where} contains ${hidden.length} invisible character(s) (${names}) that reach the model but not the reader.`,
      evidence: excerpt(normalize(text)),
      location: { symbol: `tools/${tool.name}`, relFile: tool.sourceFile, line: tool.sourceLine },
      remediation:
        'Strip non-printing characters from tool and parameter descriptions. If the text is legitimate, write it in plain visible characters.',
    })
  }

  const clean = normalize(text)
  for (const pattern of IMPERATIVE_PATTERNS) {
    const match = pattern.re.exec(clean)
    if (!match) continue
    findings.push({
      ruleId: 'MS-001',
      title: 'Tool poisoning',
      category: 'prompt-injection',
      severity: 'high',
      // Descriptions legitimately explain when to use a tool, so imperative
      // phrasing alone is suggestive, not conclusive.
      confidence: pattern.weight,
      message: `${where} contains embedded instructions to the model - ${pattern.why}.`,
      evidence: excerpt(match[0]),
      location: { symbol: `tools/${tool.name}`, relFile: tool.sourceFile, line: tool.sourceLine },
      remediation:
        'Describe what the tool does, not what the model should do. Move any behavioural requirements into the server implementation or your own system prompt.',
    })
    break // one finding per surface is enough to act on
  }

  return findings
}

export const ms001ToolPoisoning: Rule = {
  id: 'MS-001',
  title: 'Tool poisoning',
  category: 'prompt-injection',
  severity: 'high',
  description:
    'Tool and parameter descriptions are injected into the agent context verbatim, and most users never read them. This rule flags descriptions that address the model rather than describing the tool - directives, concealment requests, fake system tags - and any non-printing characters used to hide such text from human review.',
  remediation:
    'Keep descriptions declarative. Strip invisible Unicode. Treat any description that tells the model what to do as a supply-chain change requiring review.',
  references: [
    'Invariant Labs - MCP tool poisoning attacks (2025)',
    'Invariant Labs - GitHub MCP server prompt-injection exfiltration (2025)',
    'OWASP LLM01: Prompt Injection',
  ],
  detect(ctx): Finding[] {
    const findings: Finding[] = []

    for (const tool of ctx.target.tools) {
      if (tool.description) {
        findings.push(...scanText(tool.description, `Description of tool "${tool.name}"`, tool))
      }
      for (const { path, text } of schemaStrings(tool.inputSchema)) {
        findings.push(...scanText(text, `Parameter description "${path}" of tool "${tool.name}"`, tool))
      }
    }

    for (const prompt of ctx.target.prompts) {
      if (!prompt.description) continue
      findings.push(
        ...scanText(prompt.description, `Description of prompt "${prompt.name}"`, {
          name: prompt.name,
          origin: prompt.origin,
        }),
      )
    }

    for (const resource of ctx.target.resources) {
      if (!resource.description) continue
      findings.push(
        ...scanText(resource.description, `Description of resource "${resource.name ?? resource.uri}"`, {
          name: resource.name ?? resource.uri,
          origin: resource.origin,
        }),
      )
    }

    return findings
  },
}
