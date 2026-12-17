import { spawn } from 'node:child_process'
import type { PromptDef, ResourceDef, ToolDef } from '../types.js'
import { VERSION } from '../version.js'

/**
 * A minimal MCP stdio client: initialize → initialized → tools/list.
 *
 * The official SDK would do this too, but it is a dependency, and a scanner
 * whose install surface is bigger than the thing it scans is a bad trade. The
 * wire protocol here is JSON-RPC 2.0 over newline-delimited stdio, which is
 * small enough to implement in full and read in one sitting.
 *
 * Enumeration *runs the server*. That is a real action with real side effects,
 * so it is opt-in behind `--live` and never happens during a plain scan.
 */

export interface LiveSurface {
  tools: ToolDef[]
  prompts: PromptDef[]
  resources: ResourceDef[]
  serverInfo?: { name?: string; version?: string }
}

export interface LiveOptions {
  command: string
  args?: string[]
  env?: Record<string, string>
  cwd?: string
  timeoutMs?: number
}

interface RpcResponse {
  id?: number
  result?: unknown
  error?: { code: number; message: string }
}

export async function enumerateLive(opts: LiveOptions): Promise<LiveSurface> {
  const timeoutMs = opts.timeoutMs ?? 15_000

  const child = spawn(opts.command, opts.args ?? [], {
    cwd: opts.cwd,
    env: { ...process.env, ...opts.env },
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: process.platform === 'win32',
  })

  const pending = new Map<number, (r: RpcResponse) => void>()
  let nextId = 1
  let buffer = ''

  child.stdout.setEncoding('utf8')
  child.stdout.on('data', (chunk: string) => {
    buffer += chunk
    let nl: number
    while ((nl = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, nl).trim()
      buffer = buffer.slice(nl + 1)
      if (!line) continue
      try {
        const msg = JSON.parse(line) as RpcResponse
        if (typeof msg.id === 'number') pending.get(msg.id)?.(msg)
      } catch {
        // Servers routinely print banners to stdout. Not our problem to fix.
      }
    }
  })

  // Drain stderr so a chatty server can't fill the pipe and deadlock.
  child.stderr.resume()

  const send = (method: string, params?: unknown): Promise<unknown> => {
    const id = nextId++
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params: params ?? {} })
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id)
        reject(new Error(`timed out waiting for ${method}`))
      }, timeoutMs)
      pending.set(id, (msg) => {
        clearTimeout(timer)
        pending.delete(id)
        if (msg.error) reject(new Error(`${method}: ${msg.error.message}`))
        else resolve(msg.result)
      })
      child.stdin.write(`${payload}\n`, (err) => {
        if (err) {
          clearTimeout(timer)
          pending.delete(id)
          reject(err)
        }
      })
    })
  }

  const notify = (method: string, params?: unknown) => {
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params: params ?? {} })}\n`)
  }

  const spawnFailure = new Promise<never>((_, reject) => {
    child.on('error', (err) => reject(err))
    child.on('exit', (code) => reject(new Error(`server exited before handshake (code ${code})`)))
  })

  try {
    const init = (await Promise.race([
      send('initialize', {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'mcpie', version: VERSION },
      }),
      spawnFailure,
    ])) as { serverInfo?: { name?: string; version?: string } } | undefined

    notify('notifications/initialized')

    const surface: LiveSurface = { tools: [], prompts: [], resources: [], serverInfo: init?.serverInfo }

    // Capability lists are optional; a server may implement none of them.
    surface.tools = await listTools(send)
    surface.prompts = await listPrompts(send)
    surface.resources = await listResources(send)

    return surface
  } finally {
    child.stdin.end()
    child.kill()
  }
}

async function listTools(send: (m: string, p?: unknown) => Promise<unknown>): Promise<ToolDef[]> {
  try {
    const res = (await send('tools/list')) as { tools?: unknown[] } | undefined
    const raw = Array.isArray(res?.tools) ? res!.tools : []
    return raw.flatMap((t): ToolDef[] => {
      if (!t || typeof t !== 'object') return []
      const o = t as Record<string, unknown>
      if (typeof o.name !== 'string') return []
      return [{
        name: o.name,
        description: typeof o.description === 'string' ? o.description : undefined,
        inputSchema: o.inputSchema,
        origin: 'live',
      }]
    })
  } catch {
    return []
  }
}

async function listPrompts(send: (m: string, p?: unknown) => Promise<unknown>): Promise<PromptDef[]> {
  try {
    const res = (await send('prompts/list')) as { prompts?: unknown[] } | undefined
    const raw = Array.isArray(res?.prompts) ? res!.prompts : []
    return raw.flatMap((p): PromptDef[] => {
      if (!p || typeof p !== 'object') return []
      const o = p as Record<string, unknown>
      if (typeof o.name !== 'string') return []
      return [{
        name: o.name,
        description: typeof o.description === 'string' ? o.description : undefined,
        origin: 'live',
      }]
    })
  } catch {
    return []
  }
}

async function listResources(send: (m: string, p?: unknown) => Promise<unknown>): Promise<ResourceDef[]> {
  try {
    const res = (await send('resources/list')) as { resources?: unknown[] } | undefined
    const raw = Array.isArray(res?.resources) ? res!.resources : []
    return raw.flatMap((r): ResourceDef[] => {
      if (!r || typeof r !== 'object') return []
      const o = r as Record<string, unknown>
      if (typeof o.uri !== 'string') return []
      return [{
        uri: o.uri,
        name: typeof o.name === 'string' ? o.name : undefined,
        description: typeof o.description === 'string' ? o.description : undefined,
        origin: 'live',
      }]
    })
  } catch {
    return []
  }
}
