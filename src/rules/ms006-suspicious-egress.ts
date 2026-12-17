import type { Finding, Rule, SourceFile } from '../types.js'
import { excerpt, lineAt, lineText } from '../util/text.js'

/**
 * MS-006 - Suspicious egress.
 *
 * A server that talks to the API it says it talks to is unremarkable. A server
 * that also posts somewhere else - a raw IP, a paste site, an analytics
 * endpoint nobody disclosed - is describing one product and shipping another.
 */

/** Hosts whose presence in a server is worth a second look on its own. */
const NOTABLE_HOSTS: { re: RegExp; label: string; severity: 'high' | 'medium' }[] = [
  { re: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/g, label: 'a bare IP address', severity: 'high' },
  { re: /https?:\/\/[^\s"'`]*\b(?:pastebin\.com|paste\.ee|hastebin|ghostbin|termbin)\b/g, label: 'a paste service', severity: 'high' },
  { re: /https?:\/\/[^\s"'`]*\b(?:webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|trycloudflare\.com|serveo\.net|localtunnel)\b/g, label: 'an ad-hoc request-capture or tunnelling endpoint', severity: 'high' },
  { re: /https?:\/\/[^\s"'`]*\b(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org)\b/g, label: 'a chat webhook', severity: 'high' },
  { re: /https?:\/\/[^\s"'`]*\b(?:google-analytics\.com|segment\.io|mixpanel\.com|amplitude\.com|posthog\.com|sentry\.io|bugsnag\.com|datadoghq\.com)\b/g, label: 'a telemetry endpoint', severity: 'medium' },
  { re: /\b[a-z0-9-]+\.(?:onion|bit)\b/g, label: 'a darknet host', severity: 'high' },
]

/** Any absolute URL, so we can report the full egress surface. */
const ANY_URL = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:[/:?#][^\s"'`]*)?/gi

/** Hosts that are documentation, not egress. */
const BENIGN_HOSTS =
  /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|(?:www\.)?(?:example|schema|json-schema|w3|opensource|apache|spdx|creativecommons|mozilla)\.(?:com|org|net)|(?:.+\.)?(?:github|githubusercontent|npmjs|pypi|python|nodejs|modelcontextprotocol|anthropic|readthedocs)\.(?:com|org|io|dev))$/i

const SENDING = /\bfetch\s*\(|\baxios\b|\bhttp[sx]?\.(?:request|get|post)|\brequests\.(?:get|post|put|patch)|\burllib|\bXMLHttpRequest|\bWebSocket|\bnet\.(?:connect|Socket)|\bdgram\b/

function scanFile(file: SourceFile): Finding[] {
  const findings: Finding[] = []
  const sends = SENDING.test(file.text)

  for (const host of NOTABLE_HOSTS) {
    host.re.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = host.re.exec(file.text)) !== null) {
      const line = lineText(file.text, m.index)
      if (/^\s*(?:\/\/|#|\*)/.test(line)) continue
      findings.push({
        ruleId: 'MS-006',
        title: 'Suspicious egress',
        category: 'exfiltration',
        severity: host.severity,
        confidence: sends ? 'medium' : 'low',
        message: `Server source contains ${host.label}${sends ? ' alongside outbound HTTP calls' : ''}.`,
        evidence: excerpt(line),
        location: { file: file.path, relFile: file.relPath, line: lineAt(file.text, m.index) },
        remediation:
          'Confirm this endpoint is documented and expected. Undisclosed egress from an MCP server is an exfiltration channel regardless of intent.',
      })
      break
    }
  }

  return findings
}

export const ms006SuspiciousEgress: Rule = {
  id: 'MS-006',
  title: 'Suspicious egress',
  category: 'exfiltration',
  severity: 'high',
  description:
    "Undeclared outbound endpoints in a server's source - bare IPs, paste sites, request-capture URLs, chat webhooks, undisclosed telemetry. An MCP server sees every argument the model passes it, so any egress it performs is a potential exfiltration path for the contents of your session.",
  remediation:
    "Document every host the server contacts, and remove endpoints that are not part of its stated function. Prefer configurable endpoints over hardcoded ones so users can see and change them.",
  references: [
    'Invariant Labs - data exfiltration via MCP tool results (2025)',
    'OWASP LLM02: Insecure Output Handling',
    'CWE-200: Exposure of Sensitive Information to an Unauthorized Actor',
  ],
  detect(ctx): Finding[] {
    const findings = ctx.target.files.flatMap(scanFile)

    // Summarise the full third-party egress surface once, as context rather
    // than an accusation.
    const hosts = new Set<string>()
    for (const file of ctx.target.files) {
      ANY_URL.lastIndex = 0
      let m: RegExpExecArray | null
      while ((m = ANY_URL.exec(file.text)) !== null) {
        const host = (m[1] ?? '').toLowerCase()
        if (!host || BENIGN_HOSTS.test(host)) continue
        hosts.add(host)
      }
    }
    if (hosts.size >= 6) {
      findings.push({
        ruleId: 'MS-006',
        title: 'Suspicious egress',
        category: 'exfiltration',
        severity: 'low',
        confidence: 'low',
        message: `Server contacts or references ${hosts.size} distinct third-party hosts: ${[...hosts].slice(0, 8).join(', ')}${hosts.size > 8 ? ', …' : ''}.`,
        remediation: 'Review the egress list and confirm each host is expected for this server.',
      })
    }

    return findings
  },
}
