#!/usr/bin/env node
import { promises as fs } from 'node:fs'
import path from 'node:path'
import { discoverServers, configLocations } from './discovery.js'
import { buildReport } from './engine.js'
import { LOCKFILE_NAME, buildLockfile, readLockfile, writeLockfile } from './lockfile.js'
import { renderJson, renderMarkdown } from './report/json.js'
import { renderPretty } from './report/pretty.js'
import { renderSarif } from './report/sarif.js'
import { rules } from './rules/index.js'
import { gradeBelow, parseGrade } from './score.js'
import { resolveArgument, resolveDiscovered } from './target.js'
import type { ScanTarget, Severity } from './types.js'
import { c } from './util/color.js'
import { exists } from './util/fsx.js'
import { VERSION } from './version.js'

/**
 * Exit codes are an interface - CI reads them.
 *   0  clean (or findings below the failure threshold)
 *   1  findings at or above the failure threshold
 *   2  usage error
 *   3  internal error
 */
const EXIT = { ok: 0, findings: 1, usage: 2, error: 3 } as const

interface Flags {
  json: boolean
  sarif: boolean
  markdown: boolean
  verbose: boolean
  live: boolean
  fetch: boolean
  checkLock: boolean
  lockPath: string
  out?: string
  only?: string[]
  skip?: string[]
  minSeverity?: Severity
  failOn?: string
  timeoutMs: number
  cwd: string
}

const HELP = `
  ${c.orange(c.bold('mcpie'))} ${c.gray(`v${VERSION}`)} - security scanner for MCP servers

  ${c.bold('USAGE')}
    npx @arclat-ai/mcpie <command> [target] [options]   ${c.gray('# no install')}
    mcpie <command> [target] [options]                  ${c.gray('# after npm i -g @arclat-ai/mcpie')}

  ${c.bold('COMMANDS')}
    scan [target...]     Scan MCP servers. With no target, scans everything
                         configured on this machine.
    lock [target...]     Record the current tool surface to ${LOCKFILE_NAME}.
    list                 List the MCP servers mcpie can see, and where they came from.
    rules [id]           Show the rule catalogue, or one rule in full.

  ${c.bold('TARGETS')}
    (none)               Every server found in your client configs
    ./path/to/server     A local server directory
    @scope/package       An npm package (fetched with --ignore-scripts)

  ${c.bold('OPTIONS')}
    --json               Machine-readable report on stdout
    --sarif              SARIF 2.1.0 - drops straight into GitHub's Security tab
    --markdown           Markdown summary, for PR comments and job summaries
    -o, --out <file>     Write the report to a file as well
    --verbose            Show remediation and low-confidence findings
    --live               Run each server and ask it for its tools. Off by
                         default: executing an unaudited server to audit it is
                         backwards. Use only on servers you already trust.
    --no-fetch           Never download packages; scan only what is on disk
    --check-lock         Compare the tool surface against ${LOCKFILE_NAME}
    --lockfile <file>    Use a different lockfile path
    --only <ids>         Run only these rules (comma-separated, e.g. MS-001,MS-004)
    --skip <ids>         Skip these rules
    --min-severity <s>   Hide findings below critical|high|medium|low
    --fail-on <grade>    Exit 1 when any server scores below A|B|C|D|F
    --timeout <ms>       Per-server timeout for fetch and live enumeration
    -C, --cwd <dir>      Run as if from this directory
    -h, --help           This text
    -v, --version        Print the version

  ${c.bold('EXAMPLES')}
    npx @arclat-ai/mcpie scan
    npx @arclat-ai/mcpie scan ./my-server --verbose
    npx @arclat-ai/mcpie scan --sarif -o mcpie.sarif
    npx @arclat-ai/mcpie lock && npx @arclat-ai/mcpie scan --check-lock --fail-on B

  ${c.gray('Docs: https://mcpie.arclat.com  ·  Source: https://github.com/arclat-ai/mcpie')}
`

function parseArgs(argv: string[]): { command: string; targets: string[]; flags: Flags } | { error: string } {
  const flags: Flags = {
    json: false,
    sarif: false,
    markdown: false,
    verbose: false,
    live: false,
    fetch: true,
    checkLock: false,
    lockPath: LOCKFILE_NAME,
    timeoutMs: 30_000,
    cwd: process.cwd(),
  }
  const targets: string[] = []
  let command = ''

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    const next = () => argv[++i]

    switch (arg) {
      case '--json': flags.json = true; break
      case '--sarif': flags.sarif = true; break
      case '--markdown': case '--md': flags.markdown = true; break
      case '--verbose': flags.verbose = true; break
      case '--live': flags.live = true; break
      case '--no-fetch': flags.fetch = false; break
      case '--fetch': flags.fetch = true; break
      case '--check-lock': flags.checkLock = true; break
      case '--lockfile': {
        const v = next()
        if (!v) return { error: '--lockfile needs a path' }
        flags.lockPath = v
        break
      }
      case '-o': case '--out': {
        const v = next()
        if (!v) return { error: '--out needs a path' }
        flags.out = v
        break
      }
      case '--only': {
        const v = next()
        if (!v) return { error: '--only needs one or more rule IDs' }
        flags.only = v.split(',').map((s) => s.trim()).filter(Boolean)
        break
      }
      case '--skip': {
        const v = next()
        if (!v) return { error: '--skip needs one or more rule IDs' }
        flags.skip = v.split(',').map((s) => s.trim()).filter(Boolean)
        break
      }
      case '--min-severity': {
        const v = next()
        if (!v || !['critical', 'high', 'medium', 'low'].includes(v)) {
          return { error: '--min-severity must be critical, high, medium or low' }
        }
        flags.minSeverity = v as Severity
        break
      }
      case '--fail-on': {
        const v = next()
        if (!v || !parseGrade(v)) return { error: '--fail-on must be a grade: A, B, C, D or F' }
        flags.failOn = v
        break
      }
      case '--timeout': {
        const v = next()
        const ms = Number(v)
        if (!Number.isFinite(ms) || ms <= 0) return { error: '--timeout must be a positive number of milliseconds' }
        flags.timeoutMs = ms
        break
      }
      case '-C': case '--cwd': {
        const v = next()
        if (!v) return { error: '--cwd needs a directory' }
        flags.cwd = path.resolve(v)
        break
      }
      case '-h': case '--help': return { command: 'help', targets, flags }
      case '-v': case '--version': return { command: 'version', targets, flags }
      default:
        if (arg.startsWith('-')) return { error: `unknown option: ${arg}` }
        if (!command) command = arg
        else targets.push(arg)
    }
  }

  return { command: command || 'scan', targets, flags }
}

/** Resolve the set of targets a command should operate on. */
async function gatherTargets(targets: string[], flags: Flags): Promise<ScanTarget[]> {
  const opts = { cwd: flags.cwd, live: flags.live, fetch: flags.fetch, timeoutMs: flags.timeoutMs }

  if (targets.length > 0) {
    return Promise.all(targets.map((t) => resolveArgument(t, opts)))
  }

  const discovered = await discoverServers(flags.cwd)
  return Promise.all(discovered.map((s) => resolveDiscovered(s, opts)))
}

function scopeLine(targets: string[], resolved: ScanTarget[]): string {
  if (targets.length > 0) {
    return `scanning ${resolved.length} target${resolved.length === 1 ? '' : 's'}`
  }
  const configs = [...new Set(resolved.map((t) => t.configFile).filter(Boolean))]
  const where = configs.length === 1 ? path.basename(configs[0]!) : `${configs.length} config files`
  return `scanning ${resolved.length} MCP server${resolved.length === 1 ? '' : 's'} from ${where}`
}

async function cmdScan(targets: string[], flags: Flags): Promise<number> {
  const resolved = await gatherTargets(targets, flags)

  const lockfile = flags.checkLock
    ? await readLockfile(path.resolve(flags.cwd, flags.lockPath))
    : undefined

  if (flags.checkLock && !lockfile) {
    process.stderr.write(
      `${c.red('error')}: no lockfile at ${flags.lockPath}. Run \`mcpie lock\` first.\n`,
    )
    return EXIT.usage
  }

  const report = buildReport(resolved, {
    lockfile,
    only: flags.only,
    skip: flags.skip,
    minSeverity: flags.minSeverity,
    includeLowConfidence: flags.verbose,
  })

  let written: string | undefined
  if (flags.out) {
    const body = flags.sarif ? renderSarif(report) : flags.markdown ? renderMarkdown(report) : renderJson(report)
    const outPath = path.resolve(flags.cwd, flags.out)
    await fs.writeFile(outPath, body, 'utf8')
    written = path.relative(flags.cwd, outPath) || flags.out
  }

  if (flags.sarif) process.stdout.write(renderSarif(report))
  else if (flags.json) process.stdout.write(renderJson(report))
  else if (flags.markdown) process.stdout.write(renderMarkdown(report))
  else {
    process.stdout.write(
      renderPretty(report, {
        verbose: flags.verbose,
        reportPath: written,
        scope: scopeLine(targets, resolved),
      }),
    )
  }

  if (flags.failOn) {
    const threshold = parseGrade(flags.failOn)!
    const failing = report.servers.filter((s) => gradeBelow(s.grade, threshold))
    if (failing.length > 0) {
      if (!flags.json && !flags.sarif && !flags.markdown) {
        process.stderr.write(
          `${c.red('failed')}: ${failing.map((s) => `${s.name} (${s.grade})`).join(', ')} below threshold ${threshold}\n`,
        )
      }
      return EXIT.findings
    }
    return EXIT.ok
  }

  // Without an explicit threshold, only high-or-worse findings fail the run.
  return report.summary.critical + report.summary.high > 0 ? EXIT.findings : EXIT.ok
}

async function cmdLock(targets: string[], flags: Flags): Promise<number> {
  const resolved = await gatherTargets(targets, flags)
  const lockPath = path.resolve(flags.cwd, flags.lockPath)
  const previous = await readLockfile(lockPath)
  const lock = buildLockfile(resolved)
  await writeLockfile(lockPath, lock)

  const tools = lock.servers.reduce((n, s) => n + Object.keys(s.tools).length, 0)
  process.stdout.write(
    `\n  ${c.orange(c.bold('mcpie'))} ${previous ? 'updated' : 'wrote'} ${c.cyan(path.relative(flags.cwd, lockPath) || flags.lockPath)}\n` +
      `  ${lock.servers.length} server${lock.servers.length === 1 ? '' : 's'} · ${tools} tool${tools === 1 ? '' : 's'} locked\n` +
      `  ${c.gray('Commit this file, then run `mcpie scan --check-lock` to detect changes.')}\n\n`,
  )

  if (tools === 0) {
    process.stdout.write(
      `  ${c.yellow('note')}: no tool definitions were collected, so the lockfile is empty.\n` +
        `  ${c.gray('Point mcpie at a server directory, or use --live on a server you trust.')}\n\n`,
    )
  }

  return EXIT.ok
}

async function cmdList(flags: Flags): Promise<number> {
  const servers = await discoverServers(flags.cwd)
  const lines: string[] = ['']
  lines.push(`  ${c.orange(c.bold('mcpie'))} ${c.gray('· MCP servers visible from here')}`)
  lines.push('')

  if (servers.length === 0) {
    lines.push(`  ${c.gray('No servers found. Configs checked:')}`)
    for (const loc of configLocations(flags.cwd)) {
      const present = await exists(loc.file)
      lines.push(`    ${present ? c.green('found  ') : c.gray('missing')} ${c.gray(loc.file)}`)
    }
  } else {
    for (const server of servers) {
      const launch = server.url ?? [server.command, ...(server.args ?? [])].join(' ')
      lines.push(`  ${c.bold(server.name)}  ${c.gray(`[${server.client}]`)}`)
      lines.push(`    ${c.gray('launch')} ${launch}`)
      lines.push(`    ${c.gray('config')} ${c.cyan(server.configFile)}`)
    }
  }

  lines.push('')
  process.stdout.write(lines.join('\n'))
  return EXIT.ok
}

function cmdRules(targets: string[]): number {
  const wanted = targets[0]
  const lines: string[] = ['']

  if (wanted) {
    const rule = rules.find((r) => r.id.toLowerCase() === wanted.toLowerCase())
    if (!rule) {
      process.stderr.write(`${c.red('error')}: no rule with id "${wanted}"\n`)
      return EXIT.usage
    }
    lines.push(`  ${c.bold(rule.id)} - ${c.bold(rule.title)}  ${c.gray(`[${rule.category}]`)}`)
    lines.push('')
    lines.push(`  ${c.gray('default severity')} ${rule.severity}`)
    lines.push('')
    lines.push(`  ${rule.description}`)
    lines.push('')
    lines.push(`  ${c.bold('Remediation')}`)
    lines.push(`  ${rule.remediation}`)
    lines.push('')
    lines.push(`  ${c.bold('References')}`)
    for (const ref of rule.references) lines.push(`    · ${ref}`)
  } else {
    lines.push(`  ${c.orange(c.bold('mcpie'))} ${c.gray('· rule catalogue')}`)
    lines.push('')
    for (const rule of rules) {
      lines.push(`  ${c.bold(rule.id)}  ${rule.title}`)
      lines.push(`         ${c.gray(`${rule.category} · default ${rule.severity}`)}`)
    }
    lines.push('')
    lines.push(`  ${c.gray('mcpie rules MS-001 for the full text of a rule.')}`)
  }

  lines.push('')
  process.stdout.write(lines.join('\n'))
  return EXIT.ok
}

async function main(): Promise<number> {
  const parsed = parseArgs(process.argv.slice(2))
  if ('error' in parsed) {
    process.stderr.write(`${c.red('error')}: ${parsed.error}\n\nRun \`mcpie --help\`.\n`)
    return EXIT.usage
  }

  const { command, targets, flags } = parsed

  switch (command) {
    case 'help': process.stdout.write(`${HELP}\n`); return EXIT.ok
    case 'version': process.stdout.write(`${VERSION}\n`); return EXIT.ok
    case 'scan': return cmdScan(targets, flags)
    case 'lock': return cmdLock(targets, flags)
    case 'list': return cmdList(flags)
    case 'rules': return cmdRules(targets)
    default:
      process.stderr.write(`${c.red('error')}: unknown command "${command}"\n\nRun \`mcpie --help\`.\n`)
      return EXIT.usage
  }
}

main()
  .then((code) => { process.exitCode = code })
  .catch((err: unknown) => {
    process.stderr.write(`${c.red('error')}: ${(err as Error).message}\n`)
    if (process.env.MCPIE_DEBUG) process.stderr.write(`${(err as Error).stack}\n`)
    process.exitCode = EXIT.error
  })
