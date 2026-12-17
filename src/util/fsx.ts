import { promises as fs } from 'node:fs'
import path from 'node:path'
import type { SourceFile } from '../types.js'

/** Source extensions worth reading. Everything else is noise or bytes. */
const CODE_EXT = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts',
  '.py', '.rb', '.go', '.rs', '.java', '.cs', '.php',
  '.json', '.yaml', '.yml', '.toml',
])

/**
 * Directories that are somebody else's code, not the server's.
 *
 * `site-packages` and friends matter more than they look: a Python MCP server
 * installed next to its virtualenv will otherwise have the entire standard
 * library and every transitive dependency scanned, and the report fills up with
 * findings about code the maintainer never wrote.
 */
const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', 'coverage',
  '__pycache__', '.mypy_cache', '.pytest_cache', 'target',
  '.turbo', '.cache', 'vendor', 'testdata',
  // Python environments and installed packages
  '.venv', 'venv', 'virtualenv', 'site-packages', 'dist-packages',
  '.tox', '.nox', '.eggs',
])

/** A virtualenv marker. Its presence means the whole subtree is not source. */
const VENV_MARKER = 'pyvenv.cfg'

/** Files above this are almost always bundles or lockfiles; scanning them
 *  produces noise, not findings. */
const MAX_FILE_BYTES = 1_500_000
const MAX_FILES = 1500

export async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p)
    return true
  } catch {
    return false
  }
}

export async function isDirectory(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isDirectory()
  } catch {
    return false
  }
}

export async function readJson<T = unknown>(p: string): Promise<T | undefined> {
  try {
    const raw = await fs.readFile(p, 'utf8')
    return JSON.parse(stripJsonComments(raw)) as T
  } catch {
    return undefined
  }
}

/**
 * VS Code writes JSONC. A full parser is overkill; we only need to survive
 * comments and trailing commas well enough to read a config.
 */
export function stripJsonComments(input: string): string {
  let out = ''
  let inString = false
  let inLine = false
  let inBlock = false
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!
    const next = input[i + 1]
    if (inLine) {
      if (ch === '\n') { inLine = false; out += ch }
      continue
    }
    if (inBlock) {
      if (ch === '*' && next === '/') { inBlock = false; i++ }
      continue
    }
    if (inString) {
      out += ch
      if (ch === '\\') { out += next ?? ''; i++ } else if (ch === '"') inString = false
      continue
    }
    if (ch === '"') { inString = true; out += ch; continue }
    if (ch === '/' && next === '/') { inLine = true; i++; continue }
    if (ch === '/' && next === '*') { inBlock = true; i++; continue }
    out += ch
  }
  return out.replace(/,(\s*[}\]])/g, '$1')
}

/** Read every code file under `root`, bounded so a scan can't run away. */
export async function collectSourceFiles(root: string): Promise<SourceFile[]> {
  const files: SourceFile[] = []

  async function walk(dir: string, depth: number): Promise<void> {
    if (files.length >= MAX_FILES || depth > 12) return
    let entries
    try {
      entries = await fs.readdir(dir, { withFileTypes: true })
    } catch {
      return
    }

    // A virtualenv can be named anything, so the name list alone is not enough
    // - the marker file is what actually identifies one.
    if (entries.some((e) => e.isFile() && e.name === VENV_MARKER)) return

    for (const entry of entries) {
      if (files.length >= MAX_FILES) return
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || entry.name.startsWith('.')) continue
        await walk(full, depth + 1)
        continue
      }
      if (!entry.isFile()) continue
      if (!CODE_EXT.has(path.extname(entry.name))) continue
      if (entry.name === 'package-lock.json' || entry.name === 'pnpm-lock.yaml') continue
      try {
        const stat = await fs.stat(full)
        if (stat.size > MAX_FILE_BYTES) continue
        const text = await fs.readFile(full, 'utf8')
        files.push({ path: full, relPath: path.relative(root, full).split(path.sep).join('/'), text })
      } catch {
        // unreadable file - skip rather than fail the whole scan
      }
    }
  }

  await walk(root, 0)
  return files
}
