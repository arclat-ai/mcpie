import { fileURLToPath } from 'node:url'
import path from 'node:path'
import type { ScanTarget, ToolDef } from '../src/types.js'

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
export const fixtures = path.join(repoRoot, 'fixtures')

/** A target with sensible empty defaults, so tests only state what they mean. */
export function makeTarget(partial: Partial<ScanTarget> = {}): ScanTarget {
  return {
    id: partial.id ?? partial.name ?? 'test-server',
    name: partial.name ?? 'test-server',
    source: 'config',
    tools: [],
    prompts: [],
    resources: [],
    files: [],
    notes: [],
    ...partial,
  }
}

export function tool(name: string, description?: string, inputSchema?: unknown): ToolDef {
  return { name, description, inputSchema, origin: 'static' }
}

export function file(relPath: string, text: string) {
  return { path: path.join('/virtual', relPath), relPath, text }
}
