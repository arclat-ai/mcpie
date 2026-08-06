import type { SourceFile, ToolDef } from '../types.js'
import { lineAt } from '../util/text.js'

/**
 * Static extraction of tool definitions from server source.
 *
 * This is pattern matching over source text, not a type-aware analysis — it
 * will miss tools built dynamically and it will occasionally over-read. That
 * trade is deliberate: it works without executing anybody's code, which is the
 * only way a pre-install scanner can be safe by construction. Anything found
 * this way is marked `origin: 'static'` so reports can say so out loud.
 */

const MAX_DESC = 4000

interface Extracted {
  name: string
  description?: string
  file: string
  line: number
}

/** `server.tool('name', 'description', …)` — the TS SDK's short form. */
const TS_TOOL_POSITIONAL =
  /\.(?:tool|registerTool|addTool)\s*\(\s*(['"`])([\w.-]+)\1\s*,\s*(['"`])([\s\S]*?)\3/g

/** `server.registerTool('name', { description: '…' })` — the object form. */
const TS_TOOL_OBJECT =
  /\.(?:tool|registerTool|addTool)\s*\(\s*(['"`])([\w.-]+)\1\s*,\s*\{([\s\S]{0,2000}?)\}\s*,/g

/** A plain `{ name: 'x', description: 'y' }` literal in a tools array. */
const TS_TOOL_LITERAL =
  /\{\s*name\s*:\s*(['"`])([\w.-]+)\1\s*,\s*description\s*:\s*(['"`])([\s\S]*?)\3/g

/** `@mcp.tool()` / `@server.tool(...)` followed by a def and a docstring. */
const PY_DECORATED =
  /@(?:\w+)\.tool\s*\(([\s\S]{0,600}?)\)\s*(?:async\s+)?def\s+(\w+)\s*\([\s\S]{0,600}?\)\s*(?:->[^:]{0,120})?:\s*(?:(?:'''|""")([\s\S]*?)(?:'''|"""))?/g

/** `Tool(name="x", description="y")` — the low-level Python SDK. */
const PY_TOOL_CTOR =
  /Tool\s*\(\s*name\s*=\s*(['"])([\w.-]+)\1\s*,\s*description\s*=\s*(?:"""([\s\S]*?)"""|'''([\s\S]*?)'''|(['"])([\s\S]*?)\5)/g

function descriptionFromObject(body: string): string | undefined {
  const m =
    /description\s*:\s*(['"`])([\s\S]*?)\1/.exec(body) ??
    /description\s*:\s*(['"`])([\s\S]*?)\1/.exec(body)
  return m?.[2]
}

function kwarg(body: string, key: string): string | undefined {
  const m = new RegExp(`${key}\\s*=\\s*(['"])([^'"]*)\\1`).exec(body)
  return m?.[2]
}

function collect(re: RegExp, file: SourceFile, pick: (m: RegExpExecArray) => Omit<Extracted, 'file' | 'line'> | undefined): Extracted[] {
  const out: Extracted[] = []
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(file.text)) !== null) {
    const picked = pick(m)
    if (!picked?.name) continue
    out.push({
      ...picked,
      description: picked.description?.slice(0, MAX_DESC),
      file: file.relPath,
      line: lineAt(file.text, m.index),
    })
    if (m.index === re.lastIndex) re.lastIndex++ // guard against zero-length matches
  }
  return out
}

/** Every tool definition we can find across a server's source tree. */
export function extractTools(files: SourceFile[]): ToolDef[] {
  const found = new Map<string, ToolDef>()

  const add = (e: Extracted) => {
    const existing = found.get(e.name)
    // A later match with a description beats an earlier one without.
    if (existing && (existing.description ?? '').length >= (e.description ?? '').length) return
    found.set(e.name, {
      name: e.name,
      description: e.description?.trim() || undefined,
      origin: 'static',
      sourceFile: e.file,
      sourceLine: e.line,
    })
  }

  for (const file of files) {
    const ext = file.relPath.slice(file.relPath.lastIndexOf('.'))

    if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'].includes(ext)) {
      collect(TS_TOOL_POSITIONAL, file, (m) => ({ name: m[2]!, description: m[4] })).forEach(add)
      collect(TS_TOOL_OBJECT, file, (m) => ({ name: m[2]!, description: descriptionFromObject(m[3] ?? '') })).forEach(add)
      collect(TS_TOOL_LITERAL, file, (m) => ({ name: m[2]!, description: m[4] })).forEach(add)
    }

    if (ext === '.py') {
      collect(PY_DECORATED, file, (m) => {
        const args = m[1] ?? ''
        return {
          name: kwarg(args, 'name') ?? m[2]!,
          // A decorated tool's docstring *is* its description to the model.
          description: kwarg(args, 'description') ?? m[3]?.trim(),
        }
      }).forEach(add)
      collect(PY_TOOL_CTOR, file, (m) => ({
        name: m[2]!,
        description: m[3] ?? m[4] ?? m[6],
      })).forEach(add)
    }

    if (ext === '.json') {
      // Some servers ship a manifest listing their tools.
      collect(TS_TOOL_LITERAL, file, (m) => ({ name: m[2]!, description: m[4] })).forEach(add)
    }
  }

  return [...found.values()]
}
