import { spawn } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import type { DiscoveredServer } from './discovery.js'
import type { ScanTarget } from './types.js'
import { extractTools } from './collect/source.js'
import { enumerateLive } from './collect/live.js'
import { collectSourceFiles, exists, isDirectory, readJson } from './util/fsx.js'

export interface ResolveOptions {
  cwd: string
  /** Run the server and ask it for its tool list. Off by default - executing
   *  an unaudited server to audit it is exactly backwards. */
  live: boolean
  /** Download packages we can't find locally (always with --ignore-scripts). */
  fetch: boolean
  timeoutMs: number
}

const NPM_RUNNERS = new Set(['npx', 'pnpm', 'yarn', 'bunx', 'bun'])
const PY_RUNNERS = new Set(['uvx', 'uv', 'pipx'])

function runnerName(command: string): string {
  return path.posix
    .basename(command.replace(/\\/g, '/'))
    .replace(/\.(exe|cmd|bat|ps1)$/i, '')
    .toLowerCase()
}

/** Package specifier out of a launch command, e.g. `npx -y @scope/srv@1.2.3`. */
export function packageFromCommand(command: string, args: string[] = []): string | undefined {
  const bin = runnerName(command)

  if (NPM_RUNNERS.has(bin)) {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!
      if (arg.startsWith('--package=')) return arg.slice('--package='.length) || undefined
      if (arg === '--package' || arg === '-p') {
        const pkg = args[i + 1]
        if (pkg && !pkg.startsWith('-')) return pkg
      }
      if (arg.startsWith('-')) continue
      if (arg === 'dlx' || arg === 'exec' || arg === 'x') continue
      return arg
    }
  }

  if (PY_RUNNERS.has(bin)) {
    // `uvx --from relay-arclat relay-mcp` names the package after --from.
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!
      if (arg.startsWith('--from=')) return arg.slice('--from='.length) || undefined
      if (arg === '--from' && args[i + 1]) return args[i + 1]
    }
    for (const arg of args) {
      if (arg.startsWith('-')) continue
      if (arg === 'run' || arg === 'tool') continue
      return arg
    }
  }

  return undefined
}

/** Split `@scope/name@1.2.3` into its name and version. */
export function splitPackageSpec(spec: string): { name: string; version?: string } {
  const at = spec.lastIndexOf('@')
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) }
  return { name: spec }
}

/** Files that mark the root of a package, in any of the ecosystems we read. */
const PACKAGE_MARKERS = ['package.json', 'pyproject.toml', 'setup.py', 'setup.cfg', 'Cargo.toml', 'go.mod']

/**
 * Interpreters and package runners. These appear as `command` all the time, and
 * an absolute path to one points at a language installation, not at a server.
 */
const RUNNERS = new Set([
  'node', 'npx', 'pnpm', 'yarn', 'bun', 'bunx', 'deno',
  'python', 'python3', 'py', 'uv', 'uvx', 'pipx', 'pip', 'pipenv', 'poetry',
  'docker', 'podman', 'sh', 'bash', 'cmd', 'powershell', 'pwsh', 'env',
])

function isRunner(candidate: string): boolean {
  return RUNNERS.has(runnerName(candidate))
}

/**
 * A local directory the server is likely to live in, from its launch args.
 *
 * Returns `undefined` rather than guessing. An earlier version fell back to the
 * entrypoint's parent directory when no package root was found, which meant a
 * server launched as `.../Python311/Scripts/uvx.exe some-server` got the whole
 * Python installation scanned - and the report filled with findings about
 * pywin32. Reporting "no source found" is the honest answer; inventing a source
 * tree is not.
 */
async function dirFromArgs(command: string, args: string[], cwd: string): Promise<string | undefined> {
  const candidates = [command, ...args].filter((a) => !a.startsWith('-') && !isRunner(a))

  for (const candidate of candidates) {
    if (!/[\\/]/.test(candidate) && !candidate.endsWith('.js') && !candidate.endsWith('.py')) continue
    const abs = path.isAbsolute(candidate) ? candidate : path.resolve(cwd, candidate)

    // An explicitly named directory is the server, package marker or not.
    if (await isDirectory(abs)) return abs

    if (!(await exists(abs))) continue

    // A file entrypoint - walk up to the nearest package root.
    let dir = path.dirname(abs)
    for (let i = 0; i < 4; i++) {
      for (const marker of PACKAGE_MARKERS) {
        if (await exists(path.join(dir, marker))) return dir
      }
      const parent = path.dirname(dir)
      if (parent === dir) break
      dir = parent
    }
    // No package root above this file: we do not know what we are looking at.
  }

  return undefined
}

/** Look for an npm package already installed somewhere sensible. */
async function findInstalledPackage(name: string, cwd: string): Promise<string | undefined> {
  const roots = [cwd, os.homedir()]
  for (const root of roots) {
    const dir = path.join(root, 'node_modules', ...name.split('/'))
    if (await isDirectory(dir)) return dir
  }
  return undefined
}

/**
 * Fetch a package into a throwaway prefix so we can read its source.
 *
 * `--ignore-scripts` is not optional here: install scripts are arbitrary code
 * execution, and running them to check whether a package is safe would be the
 * single worst bug this tool could have.
 */
async function fetchPackage(spec: string, timeoutMs: number): Promise<{ dir?: string; note: string }> {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'mcpie-'))
  const ok = await new Promise<boolean>((resolve) => {
    const child = spawn(
      'npm',
      ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', '--silent', '--prefix', tmp, spec],
      { stdio: 'ignore', shell: process.platform === 'win32' },
    )
    const timer = setTimeout(() => { child.kill(); resolve(false) }, timeoutMs)
    child.on('error', () => { clearTimeout(timer); resolve(false) })
    child.on('exit', (code) => { clearTimeout(timer); resolve(code === 0) })
  })

  if (!ok) {
    await fs.rm(tmp, { recursive: true, force: true }).catch(() => {})
    return { note: `could not fetch ${spec} from the registry` }
  }

  const { name } = splitPackageSpec(spec)
  const dir = path.join(tmp, 'node_modules', ...name.split('/'))
  if (await isDirectory(dir)) {
    return { dir, note: `fetched ${spec} with --ignore-scripts for static analysis` }
  }
  await fs.rm(tmp, { recursive: true, force: true }).catch(() => {})
  return { note: `fetched ${spec} but could not locate it on disk` }
}

async function readPackageMeta(dir: string): Promise<{ name?: string; version?: string }> {
  const pkg = await readJson<{ name?: string; version?: string }>(path.join(dir, 'package.json'))
  if (pkg?.name) return { name: pkg.name, version: pkg.version }

  const pyproject = path.join(dir, 'pyproject.toml')
  if (await exists(pyproject)) {
    const text = await fs.readFile(pyproject, 'utf8').catch(() => '')
    const name = /^\s*name\s*=\s*["']([^"']+)["']/m.exec(text)?.[1]
    const version = /^\s*version\s*=\s*["']([^"']+)["']/m.exec(text)?.[1]
    if (name) return { name, version }
  }
  return {}
}

/** Fill in a target's source files, package metadata, and tool surface. */
async function hydrate(target: ScanTarget, opts: ResolveOptions): Promise<ScanTarget> {
  if (target.dir) {
    target.files = await collectSourceFiles(target.dir)
    const meta = await readPackageMeta(target.dir)
    target.packageName ??= meta.name
    target.packageVersion ??= meta.version
    target.tools = extractTools(target.files)
    if (target.files.length === 0) target.notes.push('no readable source files under the server directory')
  }

  if (opts.live && target.command) {
    try {
      const surface = await enumerateLive({
        command: target.command,
        args: target.args,
        env: target.env,
        cwd: target.dir,
        timeoutMs: opts.timeoutMs,
      })
      if (surface.tools.length > 0) {
        // Live definitions are what the model actually receives - they win.
        target.tools = surface.tools
      }
      target.prompts = surface.prompts
      target.resources = surface.resources
    } catch (err) {
      target.notes.push(`live enumeration failed: ${(err as Error).message}`)
    }
  }

  if (target.tools.length === 0 && !target.dir) {
    target.notes.push(
      target.url
        ? 'remote server: no local source to analyse (static rules cannot run)'
        : 'no source found locally - run with --live to enumerate tools, or scan the package directly',
    )
  }

  return target
}

/** Turn a config entry into a scannable target. */
export async function resolveDiscovered(
  server: DiscoveredServer,
  opts: ResolveOptions,
): Promise<ScanTarget> {
  const target: ScanTarget = {
    id: server.name,
    name: server.name,
    source: 'config',
    client: server.client,
    configFile: server.configFile,
    command: server.command,
    args: server.args,
    env: server.env,
    url: server.url,
    tools: [],
    prompts: [],
    resources: [],
    files: [],
    notes: [],
  }

  if (server.command) {
    target.dir = await dirFromArgs(server.command, server.args ?? [], opts.cwd)

    const spec = packageFromCommand(server.command, server.args ?? [])
    if (spec) {
      const { name, version } = splitPackageSpec(spec)
      target.packageName = name
      target.packageVersion = version
      if (!target.dir) target.dir = await findInstalledPackage(name, opts.cwd)
      if (!target.dir && opts.fetch && !PY_RUNNERS.has(runnerName(server.command))) {
        const fetched = await fetchPackage(spec, opts.timeoutMs)
        target.notes.push(fetched.note)
        target.dir = fetched.dir
      }
    }
  }

  return hydrate(target, opts)
}

/** Turn an explicit CLI argument (a path or a package spec) into a target. */
export async function resolveArgument(arg: string, opts: ResolveOptions): Promise<ScanTarget> {
  const abs = path.isAbsolute(arg) ? arg : path.resolve(opts.cwd, arg)

  if (await isDirectory(abs)) {
    const target: ScanTarget = {
      id: path.basename(abs),
      name: path.basename(abs),
      source: 'path',
      dir: abs,
      tools: [],
      prompts: [],
      resources: [],
      files: [],
      notes: [],
    }
    return hydrate(target, opts)
  }

  const { name, version } = splitPackageSpec(arg)
  const target: ScanTarget = {
    id: name,
    name,
    source: 'package',
    packageName: name,
    packageVersion: version,
    tools: [],
    prompts: [],
    resources: [],
    files: [],
    notes: [],
  }

  target.dir = await findInstalledPackage(name, opts.cwd)
  if (!target.dir && opts.fetch) {
    const fetched = await fetchPackage(arg, opts.timeoutMs)
    target.notes.push(fetched.note)
    target.dir = fetched.dir
  } else if (!target.dir) {
    target.notes.push('package not installed locally and --no-fetch was set')
  }

  return hydrate(target, opts)
}
