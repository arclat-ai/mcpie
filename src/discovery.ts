import os from 'node:os'
import path from 'node:path'
import { exists, readJson } from './util/fsx.js'

/**
 * Where MCP clients keep their server lists.
 *
 * `mcpie scan` with no arguments is only useful if it finds the servers you
 * actually run, so this list is deliberately broad: every client that ships an
 * `mcpServers` map is worth reading, and reading a config that isn't there
 * costs nothing.
 */

export interface DiscoveredServer {
  /** The key the config gave this server. */
  name: string
  client: string
  configFile: string
  command?: string
  args?: string[]
  env?: Record<string, string>
  url?: string
  /** The raw config entry, kept for rules that want to inspect it. */
  raw: Record<string, unknown>
}

export interface ConfigLocation {
  client: string
  file: string
}

/** Absolute paths to every config we know how to read on this platform. */
export function configLocations(cwd = process.cwd()): ConfigLocation[] {
  const home = os.homedir()
  const platform = process.platform
  const locations: ConfigLocation[] = []

  const claudeDesktop =
    platform === 'win32'
      ? path.join(process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json')
      : platform === 'darwin'
        ? path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
        : path.join(home, '.config', 'Claude', 'claude_desktop_config.json')

  locations.push({ client: 'claude-desktop', file: claudeDesktop })

  // Claude Code: a user-level file plus a per-project one.
  locations.push({ client: 'claude-code', file: path.join(home, '.claude.json') })
  locations.push({ client: 'claude-code', file: path.join(home, '.claude', 'settings.json') })
  locations.push({ client: 'claude-code', file: path.join(cwd, '.mcp.json') })
  locations.push({ client: 'claude-code', file: path.join(cwd, '.claude', 'settings.json') })
  locations.push({ client: 'claude-code', file: path.join(cwd, '.claude', 'settings.local.json') })

  // Cursor
  locations.push({ client: 'cursor', file: path.join(home, '.cursor', 'mcp.json') })
  locations.push({ client: 'cursor', file: path.join(cwd, '.cursor', 'mcp.json') })

  // VS Code (workspace + user)
  locations.push({ client: 'vscode', file: path.join(cwd, '.vscode', 'mcp.json') })
  const vscodeUser =
    platform === 'win32'
      ? path.join(process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming'), 'Code', 'User', 'settings.json')
      : platform === 'darwin'
        ? path.join(home, 'Library', 'Application Support', 'Code', 'User', 'settings.json')
        : path.join(home, '.config', 'Code', 'User', 'settings.json')
  locations.push({ client: 'vscode', file: vscodeUser })

  // Windsurf
  locations.push({
    client: 'windsurf',
    file: path.join(home, '.codeium', 'windsurf', 'mcp_config.json'),
  })

  // Zed
  locations.push({ client: 'zed', file: path.join(home, '.config', 'zed', 'settings.json') })

  return locations
}

/**
 * MCP server maps hide under different keys depending on the client, and VS
 * Code nests them one level deeper. Pull every map we recognise.
 */
function extractServerMaps(config: Record<string, unknown>): Record<string, unknown>[] {
  const maps: Record<string, unknown>[] = []
  const push = (v: unknown) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) maps.push(v as Record<string, unknown>)
  }

  push(config.mcpServers)
  push(config.servers) // .vscode/mcp.json
  push((config as { mcp?: { servers?: unknown } }).mcp?.servers) // VS Code settings.json
  push((config as { context_servers?: unknown }).context_servers) // Zed

  // Claude Code's ~/.claude.json carries per-project server maps.
  const projects = config.projects
  if (projects && typeof projects === 'object') {
    for (const project of Object.values(projects as Record<string, unknown>)) {
      if (project && typeof project === 'object') push((project as Record<string, unknown>).mcpServers)
    }
  }

  return maps
}

function toServer(
  name: string,
  entry: unknown,
  client: string,
  configFile: string,
): DiscoveredServer | undefined {
  if (!entry || typeof entry !== 'object') return undefined
  const raw = entry as Record<string, unknown>

  const command = typeof raw.command === 'string' ? raw.command : undefined
  const url =
    typeof raw.url === 'string' ? raw.url : typeof raw.serverUrl === 'string' ? raw.serverUrl : undefined
  if (!command && !url) return undefined

  const args = Array.isArray(raw.args) ? raw.args.filter((a): a is string => typeof a === 'string') : undefined

  let env: Record<string, string> | undefined
  if (raw.env && typeof raw.env === 'object') {
    env = {}
    for (const [k, v] of Object.entries(raw.env as Record<string, unknown>)) {
      if (typeof v === 'string') env[k] = v
    }
  }

  return { name, client, configFile, command, args, env, url, raw }
}

/** Read every known config and return the servers they declare, deduplicated. */
export async function discoverServers(cwd = process.cwd()): Promise<DiscoveredServer[]> {
  const found: DiscoveredServer[] = []
  const seen = new Set<string>()

  for (const loc of configLocations(cwd)) {
    if (!(await exists(loc.file))) continue
    const config = await readJson<Record<string, unknown>>(loc.file)
    if (!config) continue

    for (const map of extractServerMaps(config)) {
      for (const [name, entry] of Object.entries(map)) {
        const server = toServer(name, entry, loc.client, loc.file)
        if (!server) continue
        // Same server wired into two clients is one server to scan.
        const key = `${server.name}::${server.command ?? server.url}::${(server.args ?? []).join(' ')}`
        if (seen.has(key)) continue
        seen.add(key)
        found.push(server)
      }
    }
  }

  return found
}
