import type { Confidence, Finding, Grade, Severity } from './types.js'

/**
 * Scoring, in full, in one file you can read in a minute.
 *
 * A score you can't audit is a score you can't trust, so the formula is
 * deliberately simple arithmetic rather than a tuned model: every finding costs
 * points equal to its severity weight scaled by how confident the detector is,
 * with repeats of the same rule discounted so one noisy rule can't sink a
 * server on its own.
 */

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 40,
  high: 20,
  medium: 8,
  low: 2,
}

/** Low-confidence findings still cost something - just not much. */
export const CONFIDENCE_FACTOR: Record<Confidence, number> = {
  high: 1,
  medium: 0.6,
  low: 0.25,
}

/**
 * The nth finding from the same rule costs 1/n of the first. Ten instances of
 * one pattern is one problem reported ten times.
 */
function repeatDiscount(index: number): number {
  return 1 / (index + 1)
}

export function scoreFindings(findings: Finding[]): number {
  const byRule = new Map<string, Finding[]>()
  for (const finding of findings) {
    const list = byRule.get(finding.ruleId) ?? []
    list.push(finding)
    byRule.set(finding.ruleId, list)
  }

  let penalty = 0
  for (const group of byRule.values()) {
    // Worst-first, so the discount lands on the least severe repeats.
    const ordered = [...group].sort(
      (a, b) =>
        SEVERITY_WEIGHT[b.severity] * CONFIDENCE_FACTOR[b.confidence] -
        SEVERITY_WEIGHT[a.severity] * CONFIDENCE_FACTOR[a.confidence],
    )
    ordered.forEach((finding, i) => {
      penalty += SEVERITY_WEIGHT[finding.severity] * CONFIDENCE_FACTOR[finding.confidence] * repeatDiscount(i)
    })
  }

  return Math.max(0, Math.round(100 - penalty))
}

export function gradeFor(score: number, findings: Finding[]): Grade {
  // A confirmed critical is an F regardless of what the arithmetic says -
  // averaging away a command-injection finding would be dishonest.
  if (findings.some((f) => f.severity === 'critical' && f.confidence === 'high')) return 'F'
  if (score >= 90) return 'A'
  if (score >= 75) return 'B'
  if (score >= 60) return 'C'
  if (score >= 40) return 'D'
  return 'F'
}

const GRADE_ORDER: Grade[] = ['A', 'B', 'C', 'D', 'F']

export function worstGrade(grades: Grade[]): Grade {
  if (grades.length === 0) return 'A'
  return grades.reduce((worst, g) => (GRADE_ORDER.indexOf(g) > GRADE_ORDER.indexOf(worst) ? g : worst), 'A' as Grade)
}

/** True when `grade` is worse than `threshold` - the CI gate. */
export function gradeBelow(grade: Grade, threshold: Grade): boolean {
  return GRADE_ORDER.indexOf(grade) > GRADE_ORDER.indexOf(threshold)
}

export function parseGrade(value: string): Grade | undefined {
  const upper = value.toUpperCase()
  return (GRADE_ORDER as string[]).includes(upper) ? (upper as Grade) : undefined
}

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low']

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const bySeverity = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
    if (bySeverity !== 0) return bySeverity
    const byConfidence =
      CONFIDENCE_FACTOR[b.confidence] - CONFIDENCE_FACTOR[a.confidence]
    if (byConfidence !== 0) return byConfidence
    return a.ruleId.localeCompare(b.ruleId)
  })
}
