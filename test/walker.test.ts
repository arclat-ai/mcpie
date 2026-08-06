import assert from 'node:assert/strict'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { collectSourceFiles } from '../src/util/fsx.js'

/**
 * The file walker decides what a "server" even is. Getting this wrong is not a
 * cosmetic problem: scanning a bundled virtualenv fills the report with
 * findings about the Python standard library, which is code the maintainer
 * never wrote and cannot fix.
 */

async function scratch(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'mcpie-walk-'))
}

async function write(root: string, rel: string, body = 'x'): Promise<void> {
  const full = path.join(root, rel)
  await fs.mkdir(path.dirname(full), { recursive: true })
  await fs.writeFile(full, body, 'utf8')
}

test('the walker reads source and skips vendored trees', async () => {
  const root = await scratch()
  await write(root, 'src/server.py', 'print("hi")')
  await write(root, 'src/tools.ts', 'export const x = 1')
  await write(root, 'node_modules/dep/index.js', 'module.exports = {}')
  await write(root, '.venv/Lib/site-packages/requests/api.py', 'import os')
  await write(root, '__pycache__/server.cpython-311.pyc', 'bytes')
  await write(root, 'README.png', 'not source')

  const files = (await collectSourceFiles(root)).map((f) => f.relPath).sort()

  assert.deepEqual(files, ['src/server.py', 'src/tools.ts'])
})

test('a virtualenv is skipped whatever it is named', async () => {
  const root = await scratch()
  await write(root, 'server.py', 'print("hi")')
  // Not on the name list — only the marker file identifies this one.
  await write(root, 'my-env/pyvenv.cfg', 'home = /usr/bin')
  await write(root, 'my-env/Lib/site-packages/pywin32_testall.py', 'import subprocess')

  const files = (await collectSourceFiles(root)).map((f) => f.relPath)

  assert.deepEqual(files, ['server.py'])
})

test("a server's own lib/ and bin/ are still scanned", async () => {
  // Skipping these by name would hide real entrypoints in ordinary JS servers.
  const root = await scratch()
  await write(root, 'bin/cli.js', 'run()')
  await write(root, 'lib/handlers.js', 'export const h = 1')

  const files = (await collectSourceFiles(root)).map((f) => f.relPath).sort()

  assert.deepEqual(files, ['bin/cli.js', 'lib/handlers.js'])
})

test('relative paths use forward slashes on every platform', async () => {
  const root = await scratch()
  await write(root, 'a/b/c.ts', 'x')

  const files = await collectSourceFiles(root)

  assert.equal(files[0]?.relPath, 'a/b/c.ts')
  assert.ok(path.isAbsolute(files[0]!.path))
})
