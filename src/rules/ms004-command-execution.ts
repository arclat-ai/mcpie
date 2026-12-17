import type { Finding, Rule, SourceFile } from '../types.js'
import { excerpt, lineAt, lineText } from '../util/text.js'

/**
 * MS-004 - Unscoped command execution.
 *
 * The dangerous case is not that a server can run commands; plenty legitimately
 * must. It is that the command string is assembled from a tool parameter, which
 * means whoever can influence the model can influence the shell. In an agent
 * setting, "whoever can influence the model" includes any web page the agent
 * reads.
 */

interface Sink {
  re: RegExp
  name: string
  /** True when this API runs through a shell by default. */
  shell: boolean
}

const SINKS: Sink[] = [
  { re: /\b(?:child_process|childProcess|cp)\s*\.\s*exec(?:Sync)?\s*\(/g, name: 'child_process.exec', shell: true },
  { re: /\bexecSync\s*\(/g, name: 'execSync', shell: true },
  { re: /(?<![.\w])exec\s*\(/g, name: 'exec', shell: true },
  { re: /\bspawn(?:Sync)?\s*\(/g, name: 'spawn', shell: false },
  { re: /\bexecFile(?:Sync)?\s*\(/g, name: 'execFile', shell: false },
  { re: /\bos\.system\s*\(/g, name: 'os.system', shell: true },
  { re: /\bos\.popen\s*\(/g, name: 'os.popen', shell: true },
  { re: /\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\(/g, name: 'subprocess', shell: false },
  { re: /(?<![.\w])eval\s*\(/g, name: 'eval', shell: false },
  { re: /\bnew\s+Function\s*\(/g, name: 'new Function', shell: false },
  { re: /(?<![.\w])exec\s*\(\s*compile\s*\(/g, name: 'exec(compile(', shell: false },
]

/** Signals that the command text came from outside the server. */
const TAINT =
  /\b(?:args?|params?|input|arguments|request|payload|body|opts|options|query)\b\s*(?:\.|\[)|\$\{|%s|\bf["']|\.format\s*\(|\+\s*\w+\s*\+/

/** Signals that the author bounded what can run. */
const ALLOWLIST =
  /\ballow(?:ed)?[_ ]?(?:list|commands?|binaries)\b|\bALLOWED_\w+\b|\bwhitelist\b|\bpermitted\b|\bshlex\.quote\b|\bshell\s*[:=]\s*(?:false|False)\b/

const SHELL_TRUE = /\bshell\s*[:=]\s*(?:true|True)\b/

function isComment(line: string): boolean {
  return /^\s*(?:\/\/|\/\*|\*|#)/.test(line)
}

function isDeclaration(line: string): boolean {
  return /\b(?:function|async\s+function|def)\s+exec\s*\(/.test(line)
}

function scanFile(file: SourceFile): Finding[] {
  const findings: Finding[] = []
  const hasAllowlist = ALLOWLIST.test(file.text)

  for (const sink of SINKS) {
    sink.re.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = sink.re.exec(file.text)) !== null) {
      const line = lineText(file.text, m.index)
      if (isComment(line) || isDeclaration(line)) continue

      // Look at the call and a little after it - the arguments matter more
      // than the callee name.
      const window = file.text.slice(m.index, m.index + 320)
      const tainted = TAINT.test(window)
      const shellTrue = SHELL_TRUE.test(window)
      const usesShell = sink.shell || shellTrue

      if (!tainted && !usesShell) continue

      const severity = tainted && usesShell ? 'critical' : tainted ? 'high' : 'medium'
      const confidence = tainted ? (hasAllowlist ? 'medium' : 'high') : 'low'

      findings.push({
        ruleId: 'MS-004',
        title: 'Unscoped command execution',
        category: 'code',
        severity,
        confidence,
        message: tainted
          ? `${sink.name} is called with data that appears to come from tool input${
              usesShell ? ', through a shell' : ''
            }${hasAllowlist ? ' (an allowlist exists elsewhere in this file - verify it covers this call)' : ''}.`
          : `${sink.name} runs through a shell, so any future parameterisation becomes command injection.`,
        evidence: excerpt(line),
        location: { file: file.path, relFile: file.relPath, line: lineAt(file.text, m.index) },
        remediation:
          'Pass arguments as an array to execFile/spawn with shell disabled, and validate the executable against a fixed allowlist.',
      })

      // One finding per sink per file - a list of forty identical lines is
      // noise, not a report.
      break
    }
  }

  return findings
}

export const ms004CommandExecution: Rule = {
  id: 'MS-004',
  title: 'Unscoped command execution',
  category: 'code',
  severity: 'critical',
  description:
    'A server passes tool-controlled data into a process- or code-execution sink without an evident allowlist. Because tool arguments are chosen by a model that reads untrusted content, this is reachable command injection, not just a code smell.',
  remediation:
    'Never interpolate tool input into a shell string. Use array-argument spawning with `shell: false`, and constrain the executable to a fixed set.',
  references: [
    'CWE-78: OS Command Injection',
    'CWE-95: Eval Injection',
    'MCP specification - tools are model-controlled',
  ],
  detect(ctx): Finding[] {
    return ctx.target.files.flatMap(scanFile)
  },
}
