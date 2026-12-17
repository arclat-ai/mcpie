import type { Finding, Grade, ScanReport, ServerReport, Severity } from '../types.js'
import { c, padEnd, width } from '../util/color.js'

/**
 * The terminal report. This is the output almost everyone will ever see, so it
 * gets to be opinionated: worst server first, one line per finding, evidence
 * quoted, and never more detail than fits on a screen unless asked.
 */

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'CRIT',
  high: 'HIGH',
  medium: 'MED ',
  low: 'LOW ',
}

function severityColor(severity: Severity, text: string): string {
  switch (severity) {
    case 'critical': return c.bold(c.red(text))
    case 'high': return c.red(text)
    case 'medium': return c.yellow(text)
    case 'low': return c.gray(text)
  }
}

function gradeColor(grade: Grade, text: string): string {
  if (grade === 'A' || grade === 'B') return c.green(text)
  if (grade === 'C') return c.yellow(text)
  return c.red(text)
}

const GRADE_ORDER: Grade[] = ['A', 'B', 'C', 'D', 'F']

function locationOf(finding: Finding): string | undefined {
  const loc = finding.location
  if (!loc) return undefined
  const file = loc.relFile ?? loc.file
  if (file && loc.line) return `${file}:${loc.line}`
  if (file) return file
  return loc.symbol
}

function findingLines(finding: Finding, isLast: boolean, verbose: boolean): string[] {
  const branch = isLast ? '└─' : '├─'
  const cont = isLast ? '  ' : '│ '
  const lines: string[] = []

  const confidence = finding.confidence === 'high' ? '' : c.gray(` (${finding.confidence} confidence)`)
  lines.push(
    `    ${c.gray(branch)} ${severityColor(finding.severity, SEVERITY_LABEL[finding.severity])}  ${c.bold(finding.ruleId)}  ${finding.message}${confidence}`,
  )

  if (finding.evidence) {
    lines.push(`    ${c.gray(cont)}        ${c.gray(`"${finding.evidence}"`)}`)
  }
  const loc = locationOf(finding)
  if (loc) {
    lines.push(`    ${c.gray(cont)}        ${c.gray('→')} ${c.cyan(loc)}`)
  }
  if (verbose) {
    lines.push(`    ${c.gray(cont)}        ${c.gray(`fix: ${finding.remediation}`)}`)
  }

  return lines
}

function serverBlock(server: ServerReport, verbose: boolean): string[] {
  const lines: string[] = []
  const clean = server.findings.length === 0
  const mark = clean ? c.green('✔') : c.red('✖')

  const findingText = clean
    ? c.gray('no findings')
    : `${server.findings.length} finding${server.findings.length === 1 ? '' : 's'}`

  const name = padEnd(server.name, 24)
  lines.push(`  ${mark} ${c.bold(name)} ${gradeColor(server.grade, server.grade)}   ${findingText}`)

  server.findings.forEach((finding, i) => {
    lines.push(...findingLines(finding, i === server.findings.length - 1, verbose))
  })

  if (verbose || clean) {
    for (const note of server.notes) lines.push(`      ${c.gray(`· ${note}`)}`)
  } else if (server.notes.length > 0) {
    const hidden = server.notes.find((n) => n.includes('low-confidence'))
    if (hidden) lines.push(`      ${c.gray(`· ${hidden}`)}`)
  }

  return lines
}

export interface PrettyOptions {
  verbose: boolean
  /** Where the JSON report was written, if it was. */
  reportPath?: string
  /** What the scan was pointed at, for the header line. */
  scope: string
}

export function renderPretty(report: ScanReport, opts: PrettyOptions): string {
  const lines: string[] = ['']

  lines.push(
    `  ${c.orange(c.bold('mcpie'))} ${c.gray(`v${report.version}`)} - ${opts.scope}`,
  )
  lines.push('')

  // Worst first: the thing you need to act on should not be at the bottom.
  const ordered = [...report.servers].sort((a, b) => {
    const byGrade = GRADE_ORDER.indexOf(b.grade) - GRADE_ORDER.indexOf(a.grade)
    if (byGrade !== 0) return byGrade
    return a.name.localeCompare(b.name)
  })

  for (const server of ordered) lines.push(...serverBlock(server, opts.verbose))

  if (report.servers.length === 0) {
    lines.push(`  ${c.gray('No MCP servers found. Point mcpie at a directory or package to scan it directly.')}`)
  }

  lines.push('')

  const s = report.summary
  const parts: string[] = []
  if (s.critical) parts.push(severityColor('critical', `${s.critical} critical`))
  if (s.high) parts.push(severityColor('high', `${s.high} high`))
  if (s.medium) parts.push(severityColor('medium', `${s.medium} medium`))
  if (s.low) parts.push(severityColor('low', `${s.low} low`))

  const summary =
    s.findings === 0
      ? c.green('no findings')
      : `${s.findings} finding${s.findings === 1 ? '' : 's'} (${parts.join(', ')})`

  const tail = [
    summary,
    `${s.servers} server${s.servers === 1 ? '' : 's'}`,
    `worst grade ${gradeColor(s.worstGrade, s.worstGrade)}`,
  ]
  if (opts.reportPath) tail.push(`full report: ${c.cyan(opts.reportPath)}`)

  lines.push(`  ${tail.join(c.gray(' · '))}`)

  if (s.findings > 0 && !opts.verbose) {
    lines.push(`  ${c.gray('Run with --verbose for remediation steps and low-confidence findings.')}`)
  }
  lines.push(
    `  ${c.gray('A clean scan means no known patterns were detected - not that the server is safe.')}`,
  )
  lines.push('')

  return lines.join('\n')
}

/** The one-line summary used by `mcpie lock` and other short commands. */
export function bullet(text: string): string {
  return `  ${c.orange('•')} ${text}`
}

export { width }
