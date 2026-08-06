import { rules } from '../rules/index.js'
import type { Finding, ScanReport, Severity } from '../types.js'

/**
 * SARIF 2.1.0 output, so findings land in GitHub's Security tab without a
 * translation layer. GitHub reads `level` and `security-severity`; the rest is
 * for humans reading the raw file.
 */

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
}

/** GitHub buckets these into critical / high / medium / low. */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '7.5',
  medium: '5.0',
  low: '2.0',
}

function uriFor(finding: Finding): string {
  const loc = finding.location
  const file = loc?.relFile ?? loc?.file
  if (file) return file.split('\\').join('/')
  // Findings about config or protocol surface have no file; SARIF still wants
  // an artifact, so we give it a stable synthetic one.
  return loc?.symbol ? `mcp://${loc.symbol}` : 'mcp://server'
}

export function renderSarif(report: ScanReport): string {
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcpie',
            version: report.version,
            informationUri: 'https://mcpie.arclat.com',
            semanticVersion: report.version,
            rules: rules.map((rule) => ({
              id: rule.id,
              name: rule.title.replace(/[^A-Za-z0-9]/g, ''),
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              help: {
                text: `${rule.description}\n\nRemediation: ${rule.remediation}\n\nReferences:\n${rule.references.map((r) => `- ${r}`).join('\n')}`,
                markdown: [
                  `**${rule.id} — ${rule.title}**`,
                  '',
                  rule.description,
                  '',
                  `**Remediation.** ${rule.remediation}`,
                  '',
                  '**References**',
                  ...rule.references.map((r) => `- ${r}`),
                ].join('\n'),
              },
              properties: {
                category: rule.category,
                tags: ['security', 'mcp', rule.category],
                'security-severity': SECURITY_SEVERITY[rule.severity],
              },
            })),
          },
        },
        results: report.servers.flatMap((server) =>
          server.findings.map((finding) => ({
            ruleId: finding.ruleId,
            level: LEVEL[finding.severity],
            message: {
              text: `[${server.name}] ${finding.message}${finding.evidence ? ` Evidence: ${finding.evidence}` : ''}`,
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: uriFor(finding) },
                  region: finding.location?.line
                    ? { startLine: finding.location.line, startColumn: 1 }
                    : { startLine: 1, startColumn: 1 },
                },
                logicalLocations: finding.location?.symbol
                  ? [{ fullyQualifiedName: `${server.name}/${finding.location.symbol}` }]
                  : undefined,
              },
            ],
            partialFingerprints: {
              mcpieFinding: `${server.id}:${finding.ruleId}:${finding.location?.symbol ?? finding.location?.relFile ?? ''}:${finding.location?.line ?? 0}`,
            },
            properties: {
              server: server.name,
              serverGrade: server.grade,
              serverScore: server.score,
              confidence: finding.confidence,
              severity: finding.severity,
              remediation: finding.remediation,
              'security-severity': SECURITY_SEVERITY[finding.severity],
            },
          })),
        ),
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.generatedAt,
          },
        ],
      },
    ],
  }

  return `${JSON.stringify(sarif, null, 2)}\n`
}
