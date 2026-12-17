import type { ScanReport } from '../types.js'

/**
 * The JSON report is a public interface: the GitHub Action, the registry, and
 * anyone's CI script read it. Keep it additive.
 */
export function renderJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`
}

/** Markdown for a PR comment or a job summary. */
export function renderMarkdown(report: ScanReport): string {
  const lines: string[] = []
  const s = report.summary

  lines.push(`## mcpie - MCP security scan`)
  lines.push('')
  lines.push(
    `**${s.findings}** finding${s.findings === 1 ? '' : 's'} across **${s.servers}** server${s.servers === 1 ? '' : 's'} · worst grade **${s.worstGrade}**`,
  )
  lines.push('')
  lines.push('| Server | Grade | Score | Findings |')
  lines.push('|---|---|---|---|')
  for (const server of report.servers) {
    lines.push(`| \`${server.name}\` | ${server.grade} | ${server.score} | ${server.findings.length} |`)
  }

  const withFindings = report.servers.filter((x) => x.findings.length > 0)
  if (withFindings.length > 0) {
    lines.push('')
    lines.push('### Findings')
    for (const server of withFindings) {
      lines.push('')
      lines.push(`#### ${server.name}`)
      for (const finding of server.findings) {
        const loc = finding.location?.relFile
          ? ` - \`${finding.location.relFile}${finding.location.line ? `:${finding.location.line}` : ''}\``
          : finding.location?.symbol
            ? ` - \`${finding.location.symbol}\``
            : ''
        lines.push(
          `- **${finding.severity.toUpperCase()}** \`${finding.ruleId}\` ${finding.message}${loc} _(${finding.confidence} confidence)_`,
        )
      }
    }
  }

  lines.push('')
  lines.push('_A clean scan means no known patterns were detected - not that a server is safe._')
  lines.push('')
  return lines.join('\n')
}
