import assert from 'node:assert/strict'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { resolveDiscovered } from '../src/target.js'
import type { DiscoveredServer } from '../src/discovery.js'

/**
 * Resolving a config entry to a source directory is where mcpie decides what it
 * is even looking at. Guessing wrong is worse than not knowing: findings get
 * attributed to a server that does not contain the code, which is both useless
 * to the reader and unfair to the maintainer named at the top of the report.
 */

const OPTS = { cwd: process.cwd(), live: false, fetch: false, timeoutMs: 5000 }

async function scratch(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'mcpie-resolve-'))
}

async function write(root: string, rel: string, body = 'x'): Promise<void> {
  const full = path.join(root, rel)
  await fs.mkdir(path.dirname(full), { recursive: true })
  await fs.writeFile(full, body, 'utf8')
}

function server(partial: Partial<DiscoveredServer>): DiscoveredServer {
  return {
    name: 'test',
    client: 'claude-desktop',
    configFile: '/config.json',
    raw: {},
    ...partial,
  }
}

test('a runner on an absolute path does not drag in its language install', async () => {
  // Regression: `.../Python311/Scripts/uvx.exe arclat-mcp` used to resolve to
  // the Python installation, and every stray script in it got scanned.
  const root = await scratch()
  const scripts = path.join(root, 'Python311', 'Scripts')
  await write(root, 'Python311/Scripts/uvx.exe', 'binary')
  await write(root, 'Python311/Scripts/pywin32_testall.py', 'import subprocess\nsubprocess.run(cmd)')

  const target = await resolveDiscovered(
    server({ name: 'arclat', command: path.join(scripts, 'uvx.exe'), args: ['arclat-mcp'] }),
    OPTS,
  )

  assert.equal(target.dir, undefined, 'must not adopt the Python installation as the server')
  assert.deepEqual(target.files, [])
  assert.ok(
    target.notes.some((n) => /no source found locally/.test(n)),
    'should say it found nothing rather than scanning the wrong tree',
  )
})

test('an entrypoint inside a real package resolves to the package root', async () => {
  const root = await scratch()
  await write(root, 'my-server/package.json', '{"name":"my-server","version":"1.0.0"}')
  await write(root, 'my-server/dist/server.js', 'export const x = 1')

  const target = await resolveDiscovered(
    server({ command: 'node', args: [path.join(root, 'my-server', 'dist', 'server.js')] }),
    OPTS,
  )

  assert.equal(target.dir, path.join(root, 'my-server'))
  assert.equal(target.packageName, 'my-server')
  assert.equal(target.packageVersion, '1.0.0')
})

test('a Python entrypoint resolves via pyproject.toml', async () => {
  const root = await scratch()
  await write(root, 'py-server/pyproject.toml', '[project]\nname = "py-server"\nversion = "2.1.0"\n')
  await write(root, 'py-server/src/main.py', 'print(1)')

  const target = await resolveDiscovered(
    server({ command: 'python', args: [path.join(root, 'py-server', 'src', 'main.py')] }),
    OPTS,
  )

  assert.equal(target.dir, path.join(root, 'py-server'))
  assert.equal(target.packageName, 'py-server')
  assert.equal(target.packageVersion, '2.1.0')
})

test('an explicitly named directory is taken at face value', async () => {
  // `uv --directory <dir> run server` names the server outright; requiring a
  // package marker there would throw away a certainty.
  const root = await scratch()
  await write(root, 'plain/server.py', 'print(1)')

  const target = await resolveDiscovered(
    server({ command: 'uv', args: ['--directory', path.join(root, 'plain'), 'run', 'server'] }),
    OPTS,
  )

  assert.equal(target.dir, path.join(root, 'plain'))
})

test('a remote server says so instead of inventing a source tree', async () => {
  const target = await resolveDiscovered(
    server({ name: 'remote', url: 'https://notes.example.com/mcp' }),
    OPTS,
  )

  assert.equal(target.dir, undefined)
  assert.ok(target.notes.some((n) => /remote server/.test(n)))
})

test('a Windows .exe Python runner does not trigger an npm fetch', async () => {
  const target = await resolveDiscovered(
    server({ name: 'py', command: 'C:\\Python311\\Scripts\\uvx.exe', args: ['some-py-mcp'] }),
    { ...OPTS, fetch: true },
  )

  assert.equal(target.packageName, 'some-py-mcp')
  assert.ok(!target.notes.some((n) => /could not fetch/.test(n)))
})
