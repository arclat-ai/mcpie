import { createHash } from 'node:crypto'
import { promises as fs } from 'node:fs'
import type { LockEntry, Lockfile, ScanTarget } from './types.js'
import { VERSION } from './version.js'

export const LOCKFILE_NAME = 'mcpie-lock.json'

/**
 * A tool's *semantic* surface: the parts a model reads and acts on.
 *
 * Formatting is normalized away deliberately — reindenting a schema is not a
 * rug pull, and a lockfile that cries wolf on whitespace is a lockfile people
 * turn off. Invisible characters are *not* normalized away: a description that
 * gains a zero-width payload has genuinely changed.
 */
export function hashTool(name: string, description: string | undefined, inputSchema: unknown): string {
  const canonical = JSON.stringify({
    name,
    description: (description ?? '').replace(/\s+/g, ' ').trim(),
    inputSchema: canonicalize(inputSchema),
  })
  return createHash('sha256').update(canonical).digest('hex').slice(0, 32)
}

/** Key-order-independent JSON, so `{a,b}` and `{b,a}` hash the same. */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize)
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = canonicalize((value as Record<string, unknown>)[key])
    }
    return out
  }
  return value
}

export function lockEntryFor(target: ScanTarget): LockEntry {
  const tools: Record<string, string> = {}
  for (const tool of [...target.tools].sort((a, b) => a.name.localeCompare(b.name))) {
    tools[tool.name] = hashTool(tool.name, tool.description, tool.inputSchema)
  }
  const surfaceHash = createHash('sha256')
    .update(JSON.stringify(tools))
    .digest('hex')
    .slice(0, 32)

  return {
    id: target.id,
    name: target.name,
    packageName: target.packageName,
    packageVersion: target.packageVersion,
    surfaceHash,
    tools,
  }
}

export function buildLockfile(targets: ScanTarget[]): Lockfile {
  return {
    lockfileVersion: 1,
    generatedBy: `@arclat-ai/mcpie@${VERSION}`,
    generatedAt: new Date().toISOString(),
    servers: targets.map(lockEntryFor).sort((a, b) => a.id.localeCompare(b.id)),
  }
}

export async function writeLockfile(path: string, lock: Lockfile): Promise<void> {
  await fs.writeFile(path, `${JSON.stringify(lock, null, 2)}\n`, 'utf8')
}

export async function readLockfile(path: string): Promise<Lockfile | undefined> {
  try {
    const parsed = JSON.parse(await fs.readFile(path, 'utf8')) as Lockfile
    if (parsed.lockfileVersion !== 1) return undefined
    return parsed
  } catch {
    return undefined
  }
}
