import { rules as allRules } from './rules/index.js'
import { gradeFor, scoreFindings, sortFindings, worstGrade } from './score.js'
import type {
  Finding,
  Lockfile,
  Rule,
  ScanReport,
  ScanTarget,
  ServerReport,
  Severity,
} from './types.js'
import { VERSION } from './version.js'

export interface EngineOptions {
  lockfile?: Lockfile
  /** Only run these rule IDs. */
  only?: string[]
  /** Drop these rule IDs. */
  skip?: string[]
  /** Hide findings below this severity. */
  minSeverity?: Severity
  /** Hide low-confidence findings (they are shown under --verbose). */
  includeLowConfidence?: boolean
}

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low']

function selectRules(opts: EngineOptions): Rule[] {
  let selected = allRules
  if (opts.only?.length) {
    const wanted = new Set(opts.only.map((id) => id.toUpperCase()))
    selected = selected.filter((r) => wanted.has(r.id.toUpperCase()))
  }
  if (opts.skip?.length) {
    const unwanted = new Set(opts.skip.map((id) => id.toUpperCase()))
    selected = selected.filter((r) => !unwanted.has(r.id.toUpperCase()))
  }
  return selected
}

/** Two findings that say the same thing about the same place are one finding. */
function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>()
  const out: Finding[] = []
  for (const finding of findings) {
    const key = [
      finding.ruleId,
      finding.message,
      finding.location?.relFile ?? finding.location?.file ?? '',
      finding.location?.line ?? '',
      finding.location?.symbol ?? '',
    ].join('|')
    if (seen.has(key)) continue
    seen.add(key)
    out.push(finding)
  }
  return out
}

export function runRules(target: ScanTarget, allTargets: ScanTarget[], opts: EngineOptions = {}): Finding[] {
  const findings: Finding[] = []
  for (const rule of selectRules(opts)) {
    try {
      findings.push(...rule.detect({ target, allTargets, lockfile: opts.lockfile }))
    } catch (err) {
      // A broken rule must not take the scan down with it - the other seven
      // still have something useful to say.
      target.notes.push(`rule ${rule.id} failed: ${(err as Error).message}`)
    }
  }
  return sortFindings(dedupe(findings))
}

function filterForDisplay(findings: Finding[], opts: EngineOptions): Finding[] {
  let out = findings
  if (opts.minSeverity) {
    const max = SEVERITY_ORDER.indexOf(opts.minSeverity)
    out = out.filter((f) => SEVERITY_ORDER.indexOf(f.severity) <= max)
  }
  if (!opts.includeLowConfidence) {
    out = out.filter((f) => f.confidence !== 'low')
  }
  return out
}

export function buildReport(targets: ScanTarget[], opts: EngineOptions = {}): ScanReport {
  const servers: ServerReport[] = targets.map((target) => {
    const all = runRules(target, targets, opts)
    const shown = filterForDisplay(all, opts)

    // Score on everything the rules found, then report the filtered view.
    // Hiding a finding from the terminal should not improve the grade.
    const score = scoreFindings(all)
    const afterSeverity = opts.minSeverity
      ? filterForDisplay(all, { minSeverity: opts.minSeverity, includeLowConfidence: true })
      : all
    const hiddenLowConfidence = opts.includeLowConfidence
      ? 0
      : afterSeverity.filter((f) => f.confidence === 'low').length

    const notes = [...target.notes]
    if (hiddenLowConfidence > 0) {
      notes.push(`${hiddenLowConfidence} low-confidence finding(s) hidden - re-run with --verbose to see them`)
    }

    return {
      id: target.id,
      name: target.name,
      source: target.source,
      client: target.client,
      configFile: target.configFile,
      packageName: target.packageName,
      packageVersion: target.packageVersion,
      score,
      grade: gradeFor(score, all),
      findings: shown,
      notes,
      collection: {
        tools: target.tools.length,
        toolsOrigin:
          target.tools.length === 0 ? 'none' : (target.tools[0]!.origin satisfies 'live' | 'static'),
        filesScanned: target.files.length,
      },
    }
  })

  const shownFindings = servers.flatMap((s) => s.findings)
  const count = (severity: Severity) => shownFindings.filter((f) => f.severity === severity).length

  return {
    tool: 'mcpie',
    version: VERSION,
    generatedAt: new Date().toISOString(),
    summary: {
      servers: servers.length,
      findings: shownFindings.length,
      critical: count('critical'),
      high: count('high'),
      medium: count('medium'),
      low: count('low'),
      worstGrade: worstGrade(servers.map((s) => s.grade)),
    },
    servers,
  }
}
