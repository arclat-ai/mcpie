import type { Finding, Rule } from '../types.js'
import { excerpt, lineAt, lineText } from '../util/text.js'

/**
 * MS-003 - Over-broad filesystem scope.
 *
 * A filesystem server rooted at `~` can read your SSH keys, your `.env` files,
 * and your browser cookies. Nothing about that is a vulnerability in the
 * server - it is doing exactly what it was configured to do. It is a
 * vulnerability in the *configuration*, which is why it needs flagging at the
 * config layer where it was introduced.
 */

/** Roots that hand a server the whole machine or the whole user account. */
const BROAD_ROOTS = [
  { re: /^[~]$|^[~][\\/]$/, label: 'the entire home directory' },
  { re: /^\/$/, label: 'the filesystem root' },
  { re: /^[A-Za-z]:[\\/]?$/, label: 'an entire Windows drive' },
  { re: /^\/(?:Users|home)\/?$/, label: 'all user home directories' },
  { re: /^\/(?:etc|var|usr|opt|root)\/?$/, label: 'a system directory' },
  { re: /^%USERPROFILE%[\\/]?$/i, label: 'the entire user profile' },
  { re: /^\$HOME[\\/]?$/, label: 'the entire home directory' },
]

/** Directories that are sensitive even when the root is otherwise narrow. */
const SENSITIVE = [
  { re: /[~/\\]\.ssh\b/, label: 'SSH keys' },
  { re: /[~/\\]\.aws\b/, label: 'AWS credentials' },
  { re: /[~/\\]\.config\b/, label: 'application configuration' },
  { re: /[~/\\]\.gnupg\b/, label: 'GPG keys' },
  { re: /\.env(?:\.[\w-]+)?$/, label: 'environment files' },
  { re: /[~/\\]\.kube\b/, label: 'Kubernetes credentials' },
  { re: /Library[\\/]Keychains/, label: 'the macOS keychain' },
]

/** Path-traversal support in a schema means scope is advisory, not enforced. */
const TRAVERSAL = /(?:\.\.[\\/]){1,}|\bpath traversal\b|\ballow(?:s|ed)? (?:absolute|arbitrary) paths?\b/gi

/** Filesystem-ish servers, by the shape of their launch spec. */
function looksFilesystem(name: string, args: string[]): boolean {
  const joined = `${name} ${args.join(' ')}`.toLowerCase()
  return /filesystem|file-system|files?\b|directory|folder|fs\b/.test(joined)
}

export const ms003FilesystemScope: Rule = {
  id: 'MS-003',
  title: 'Over-broad filesystem scope',
  category: 'permissions',
  severity: 'medium',
  description:
    'A server is granted a filesystem root wide enough to reach credentials, keys, and unrelated projects, or exposes a path parameter with no evident containment. Broad scope turns any prompt-injection bug elsewhere in the session into a full read of the user\'s disk.',
  remediation:
    'Scope filesystem servers to the specific project directory they need. Reject absolute paths and `..` segments inside the server rather than relying on the configured root.',
  references: [
    'MCP specification - roots and least privilege',
    'CWE-22: Improper Limitation of a Pathname to a Restricted Directory',
  ],
  detect(ctx): Finding[] {
    const findings: Finding[] = []
    const target = ctx.target
    const args = target.args ?? []

    // 1. Config-declared roots.
    const rootCandidates: string[] = []
    for (const arg of args) {
      if (arg.startsWith('-')) continue
      if (/^[~/]|^[A-Za-z]:[\\/]|^%[A-Z_]+%|^\$[A-Z_]+/.test(arg)) rootCandidates.push(arg)
    }
    for (const value of Object.values(target.env ?? {})) {
      if (/^[~/]|^[A-Za-z]:[\\/]/.test(value)) rootCandidates.push(value)
    }

    for (const root of rootCandidates) {
      const broad = BROAD_ROOTS.find((b) => b.re.test(root))
      if (broad) {
        findings.push({
          ruleId: 'MS-003',
          title: 'Over-broad filesystem scope',
          category: 'permissions',
          severity: 'high',
          confidence: 'high',
          message: `Server "${target.name}" is configured with a root covering ${broad.label} ("${root}").`,
          evidence: root,
          location: { file: target.configFile, symbol: `config/${target.name}` },
          remediation: 'Replace this root with the specific project directory the server needs.',
        })
        continue
      }
      const sensitive = SENSITIVE.find((s) => s.re.test(root))
      if (sensitive) {
        findings.push({
          ruleId: 'MS-003',
          title: 'Over-broad filesystem scope',
          category: 'permissions',
          severity: 'high',
          confidence: 'high',
          message: `Server "${target.name}" is given a path containing ${sensitive.label} ("${root}").`,
          evidence: root,
          location: { file: target.configFile, symbol: `config/${target.name}` },
          remediation: 'Remove this path. No MCP server needs standing access to credential directories.',
        })
      }
    }

    // 2. A filesystem-shaped server with no root at all takes its default,
    //    which is usually the process cwd - or everything.
    if (
      target.source === 'config' &&
      target.command &&
      looksFilesystem(target.name, args) &&
      rootCandidates.length === 0
    ) {
      findings.push({
        ruleId: 'MS-003',
        title: 'Over-broad filesystem scope',
        category: 'permissions',
        severity: 'medium',
        confidence: 'low',
        message: `Server "${target.name}" looks filesystem-oriented but declares no explicit root, so its scope is whatever the server defaults to.`,
        location: { file: target.configFile, symbol: `config/${target.name}` },
        remediation: 'Pass an explicit allowed directory so the scope is visible in the config.',
      })
    }

    // 3. Path parameters in tool schemas, and traversal hints in source.
    for (const tool of target.tools) {
      const schema = JSON.stringify(tool.inputSchema ?? {})
      if (!/"(?:path|file_?path|filename|dir|directory|root)"/i.test(schema)) continue
      const hasContainment = /relative|within|must be inside|restricted to|allowed/i.test(schema)
      if (hasContainment) continue
      findings.push({
        ruleId: 'MS-003',
        title: 'Over-broad filesystem scope',
        category: 'permissions',
        severity: 'medium',
        confidence: 'low',
        message: `Tool "${tool.name}" accepts a path parameter with no documented containment.`,
        location: { symbol: `tools/${tool.name}`, relFile: tool.sourceFile, line: tool.sourceLine },
        remediation:
          'Document and enforce the allowed root: resolve the path and reject anything that escapes it.',
      })
    }

    for (const file of target.files) {
      TRAVERSAL.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = TRAVERSAL.exec(file.text)) !== null) {
        // `../` in an import or re-export is ordinary; in a joined user path it is not.
        const line = lineText(file.text, match.index)
        if (!/join|resolve|open|read|write|path/i.test(line)) continue
        if (/^\s*(?:import\b|from\s+['".]|.*\brequire\s*\(|export\s+(?:\*|\{[^}]*\})\s+from\b)/.test(line)) continue
        findings.push({
          ruleId: 'MS-003',
          title: 'Over-broad filesystem scope',
          category: 'permissions',
          severity: 'medium',
          confidence: 'low',
          message: 'Path handling joins traversal segments without an evident containment check.',
          evidence: excerpt(line),
          location: { file: file.path, relFile: file.relPath, line: lineAt(file.text, match.index) },
          remediation: 'Resolve the final path and verify it still starts with the allowed root.',
        })
        break
      }
    }

    return findings
  },
}
