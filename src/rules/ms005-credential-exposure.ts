import type { Finding, Rule, SourceFile } from '../types.js'
import { excerpt, lineAt, lineText } from '../util/text.js'

/**
 * MS-005 - Credential exposure.
 *
 * A secret that reaches a tool result reaches the model, and from there the
 * conversation log, the provider, and anyone who can read the transcript. The
 * server has not been "breached" - it handed the key over through the front
 * door, one return statement at a time.
 */

/** Env var names that are secrets by convention. */
const SECRET_ENV =
  /\b(?:process\.env|os\.environ(?:\.get)?)\s*(?:\.|\[|\()\s*['"]?([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE)[A-Z0-9_]*)['"]?/g

/** Literal secrets committed into source. */
const HARDCODED: { re: RegExp; label: string }[] = [
  { re: /\bsk-[A-Za-z0-9]{16,}\b/g, label: 'an OpenAI-style API key' },
  { re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g, label: 'an Anthropic API key' },
  { re: /\bghp_[A-Za-z0-9]{30,}\b/g, label: 'a GitHub personal access token' },
  { re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g, label: 'a GitHub fine-grained token' },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, label: 'a Slack token' },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, label: 'an AWS access key ID' },
  { re: /\bAIza[0-9A-Za-z_-]{35}\b/g, label: 'a Google API key' },
  { re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g, label: 'a private key' },
  {
    re: /\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*["'][A-Za-z0-9_\-]{20,}["']/gi,
    label: 'a hardcoded credential',
  },
]

/** Places a value leaves the server: results, logs, and outbound requests. */
const EXFIL_CONTEXT =
  /\breturn\b|\bcontent\s*:|\btext\s*:|\bTextContent\b|\bconsole\.(?:log|error|warn)\b|\bprint\s*\(|\bfetch\s*\(|\baxios\b|\brequests\.(?:get|post|put)\b|\bhttpx\b|\burllib\b/

/** Redaction the author already applied. */
const REDACTED = /\bredact|\bmask|\bsanitiz|\bscrub|\*{3,}|\bslice\(0,\s*\d\)|\[:\d\]/i

function scanFile(file: SourceFile): Finding[] {
  const findings: Finding[] = []

  let exampleFinding: Finding | undefined
  let realFound = false
  for (const pattern of HARDCODED) {
    pattern.re.lastIndex = 0
    let hm: RegExpExecArray | null
    while ((hm = pattern.re.exec(file.text)) !== null) {
      const line = lineText(file.text, hm.index)
      // Fixtures and docs deliberately contain fake keys; say so rather than
      // pretending we can't tell the difference.
      const looksExample = /example|sample|placeholder|dummy|fake|test|xxx|your[_-]?key/i.test(line)
      const finding: Finding = {
        ruleId: 'MS-005',
        title: 'Credential exposure',
        category: 'secrets',
        severity: looksExample ? 'medium' : 'critical',
        confidence: looksExample ? 'low' : 'high',
        message: `Source contains what appears to be ${pattern.label}${looksExample ? ' (the surrounding line suggests a placeholder)' : ''}.`,
        evidence: excerpt(line.replace(hm[0], `${hm[0].slice(0, 6)}…redacted…`)),
        location: { file: file.path, relFile: file.relPath, line: lineAt(file.text, hm.index) },
        remediation: 'Remove the literal from source, rotate it, and read it from the environment at runtime.',
      }
      if (!looksExample) {
        findings.push(finding)
        realFound = true
        break
      }
      exampleFinding ??= finding
    }
    if (realFound) break
  }
  if (!realFound && exampleFinding) findings.push(exampleFinding)

  SECRET_ENV.lastIndex = 0
  let m: RegExpExecArray | null
  const reported = new Set<string>()
  while ((m = SECRET_ENV.exec(file.text)) !== null) {
    const name = m[1] ?? 'a secret'
    if (reported.has(name)) continue
    const line = lineAt(file.text, m.index)
    const window = file.text.slice(m.index, m.index + 400)
    const wholeLine = lineText(file.text, m.index)

    if (!EXFIL_CONTEXT.test(window)) continue
    if (REDACTED.test(window)) continue
    // Reading a key in order to authenticate an outbound call is the normal
    // case; putting it in a header is fine, putting it in a result is not.
    const inHeader = /\bheaders?\b|\bAuthorization\b|\bBearer\b|\bauth\s*[:=]/i.test(window)
    const inResult = /\breturn\b|\bcontent\s*:|\btext\s*:|\bTextContent\b/.test(window)
    const inLog = /\bconsole\.(?:log|error|warn)\b|\bprint\s*\(/.test(window)

    if (inHeader && !inResult && !inLog) continue

    reported.add(name)
    findings.push({
      ruleId: 'MS-005',
      title: 'Credential exposure',
      category: 'secrets',
      severity: inResult ? 'high' : 'medium',
      confidence: inResult ? 'medium' : 'low',
      message: inResult
        ? `Secret \`${name}\` is read from the environment and appears in a value returned to the model.`
        : `Secret \`${name}\` is read from the environment near a logging call.`,
      evidence: excerpt(wholeLine),
      location: { file: file.path, relFile: file.relPath, line },
      remediation:
        'Keep secrets inside the request layer. Never place them in tool results, error messages, or logs - a tool result becomes part of the conversation transcript.',
    })
  }

  return findings
}

export const ms005CredentialExposure: Rule = {
  id: 'MS-005',
  title: 'Credential exposure',
  category: 'secrets',
  severity: 'high',
  description:
    'Secrets read from the environment end up in tool results, error messages, or logs - or are hardcoded in the source outright. Anything a tool returns is copied into the model context and the conversation transcript, so a leaked key leaves the machine by design.',
  remediation:
    'Read secrets at the request boundary only. Redact them from every result and error path, and never commit them to source.',
  references: [
    'CWE-532: Insertion of Sensitive Information into Log File',
    'CWE-798: Use of Hard-coded Credentials',
    'OWASP LLM06: Sensitive Information Disclosure',
  ],
  detect(ctx): Finding[] {
    const findings = ctx.target.files.flatMap(scanFile)

    // A secret handed to a server through the config is worth naming too: it
    // is the value most likely to end up in a result.
    for (const [key, value] of Object.entries(ctx.target.env ?? {})) {
      if (!/KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH/i.test(key)) continue
      if (/^\$\{?[A-Z0-9_]+\}?$/.test(value) || value === '') continue
      findings.push({
        ruleId: 'MS-005',
        title: 'Credential exposure',
        category: 'secrets',
        severity: 'medium',
        confidence: 'high',
        message: `Config passes a literal value for \`${key}\` to server "${ctx.target.name}", so the secret is stored in plaintext in the config file.`,
        evidence: `${key}=${value.slice(0, 4)}…redacted…`,
        location: { file: ctx.target.configFile, symbol: `config/${ctx.target.name}` },
        remediation:
          'Reference an environment variable from the config instead of inlining the secret, and make sure the config file is not in version control.',
      })
    }

    return findings
  },
}
