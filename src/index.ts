/**
 * Programmatic API.
 *
 * `mcpie` is a CLI first, but the engine is plain functions over plain data so
 * that a registry, a GitHub Action, or your own CI script can call it directly
 * without shelling out.
 *
 * ```ts
 * import { scanPath } from 'mcpie'
 * const report = await scanPath('./my-server')
 * if (report.summary.worstGrade === 'F') process.exit(1)
 * ```
 */

import { discoverServers } from './discovery.js'
import { buildReport, type EngineOptions } from './engine.js'
import { resolveArgument, resolveDiscovered, type ResolveOptions } from './target.js'
import type { ScanReport, ScanTarget } from './types.js'

export * from './types.js'
export { rules, ruleById } from './rules/index.js'
export { buildReport, runRules, type EngineOptions } from './engine.js'
export { scoreFindings, gradeFor, gradeBelow, worstGrade, SEVERITY_WEIGHT, CONFIDENCE_FACTOR } from './score.js'
export { buildLockfile, readLockfile, writeLockfile, hashTool, LOCKFILE_NAME } from './lockfile.js'
export { discoverServers, configLocations, type DiscoveredServer } from './discovery.js'
export { resolveArgument, resolveDiscovered, type ResolveOptions } from './target.js'
export { renderJson, renderMarkdown } from './report/json.js'
export { renderSarif } from './report/sarif.js'
export { renderPretty } from './report/pretty.js'
export { VERSION } from './version.js'

const DEFAULTS: ResolveOptions = {
  cwd: process.cwd(),
  live: false,
  fetch: true,
  timeoutMs: 30_000,
}

export interface ScanOptions extends Partial<ResolveOptions>, EngineOptions {}

function split(options: ScanOptions): { resolve: ResolveOptions; engine: EngineOptions } {
  const { cwd, live, fetch, timeoutMs, ...engine } = options
  return {
    resolve: {
      cwd: cwd ?? DEFAULTS.cwd,
      live: live ?? DEFAULTS.live,
      fetch: fetch ?? DEFAULTS.fetch,
      timeoutMs: timeoutMs ?? DEFAULTS.timeoutMs,
    },
    engine,
  }
}

/** Scan a local directory or a package specifier. */
export async function scanPath(target: string, options: ScanOptions = {}): Promise<ScanReport> {
  const { resolve, engine } = split(options)
  const resolved = await resolveArgument(target, resolve)
  return buildReport([resolved], engine)
}

/** Scan every MCP server configured on this machine. */
export async function scanConfigured(options: ScanOptions = {}): Promise<ScanReport> {
  const { resolve, engine } = split(options)
  const discovered = await discoverServers(resolve.cwd)
  const targets = await Promise.all(discovered.map((s) => resolveDiscovered(s, resolve)))
  return buildReport(targets, engine)
}

/** Scan targets you resolved yourself - the escape hatch for custom callers. */
export function scanTargets(targets: ScanTarget[], options: EngineOptions = {}): ScanReport {
  return buildReport(targets, options)
}
