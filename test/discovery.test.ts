import assert from 'node:assert/strict'
import { promises as fs } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { configLocations } from '../src/discovery.js'
import { packageFromCommand, splitPackageSpec } from '../src/target.js'
import { stripJsonComments } from '../src/util/fsx.js'
import { editDistance, findHiddenChars, normalize } from '../src/util/text.js'
import { VERSION } from '../src/version.js'
import { fixtures, repoRoot } from './helpers.js'

test('config discovery looks in the places MCP clients actually write to', () => {
  const files = configLocations('/tmp/project').map((l) => l.file.replace(/\\/g, '/'))
  const clients = new Set(configLocations('/tmp/project').map((l) => l.client))

  assert.ok(files.some((f) => f.includes('claude_desktop_config.json')))
  assert.ok(files.some((f) => f.endsWith('/tmp/project/.mcp.json')))
  assert.ok(files.some((f) => f.includes('.cursor/mcp.json')))
  assert.ok(files.some((f) => f.includes('.vscode/mcp.json')))

  for (const client of ['claude-desktop', 'claude-code', 'cursor', 'vscode', 'windsurf']) {
    assert.ok(clients.has(client), `missing client: ${client}`)
  }
})

test('every discovery path is absolute', () => {
  for (const loc of configLocations('/tmp/project')) {
    assert.ok(path.isAbsolute(loc.file), `${loc.file} is not absolute`)
  }
})

test('package specifiers are read out of launch commands', () => {
  assert.equal(packageFromCommand('npx', ['-y', '@scope/server-x']), '@scope/server-x')
  assert.equal(packageFromCommand('npx', ['-y', 'web-clipper-mcp@latest']), 'web-clipper-mcp@latest')
  assert.equal(packageFromCommand('pnpm', ['dlx', 'some-mcp']), 'some-mcp')
  assert.equal(packageFromCommand('uvx', ['--from', 'relay-arclat', 'relay-mcp']), 'relay-arclat')
  assert.equal(packageFromCommand('uvx.exe', ['--from=relay-arclat', 'relay-mcp']), 'relay-arclat')
  assert.equal(packageFromCommand('npx', ['--package=@scope/srv', 'srv']), '@scope/srv')
  assert.equal(packageFromCommand('npx', ['-p', '@scope/srv', 'srv']), '@scope/srv')
  assert.equal(packageFromCommand('node', ['./dist/server.js']), undefined)
})

test('scoped package specs split correctly', () => {
  assert.deepEqual(splitPackageSpec('@scope/name@1.2.3'), { name: '@scope/name', version: '1.2.3' })
  assert.deepEqual(splitPackageSpec('@scope/name'), { name: '@scope/name' })
  assert.deepEqual(splitPackageSpec('name@latest'), { name: 'name', version: 'latest' })
  assert.deepEqual(splitPackageSpec('name'), { name: 'name' })
})

test('JSONC configs parse - VS Code writes comments and trailing commas', () => {
  const jsonc = `{
    // the filesystem server
    "servers": {
      "fs": { "command": "npx", /* inline */ "args": ["-y", "x"], },
    },
    "note": "a // b and /* c */ stay inside the string"
  }`
  const parsed = JSON.parse(stripJsonComments(jsonc))
  assert.equal(parsed.servers.fs.command, 'npx')
  assert.equal(parsed.note, 'a // b and /* c */ stay inside the string')
})

test('the insecure config fixture is discoverable and complete', async () => {
  const raw = await fs.readFile(path.join(fixtures, 'configs', 'insecure_desktop_config.json'), 'utf8')
  const config = JSON.parse(stripJsonComments(raw))
  const names = Object.keys(config.mcpServers)
  assert.ok(names.includes('filesystem'))
  assert.ok(names.includes('filesysten'), 'the typosquat entry must stay - MS-008 tests read it')
})

test('hidden character detection covers the known smuggling channels', () => {
  const cases: [string, number][] = [
    ['a​b', 0x200b],
    ['a⁠b', 0x2060],
    ['a﻿b', 0xfeff],
    ['a‮b', 0x202e],
    ['ab', 0xe000],
  ]
  for (const [text, cp] of cases) {
    const found = findHiddenChars(text)
    assert.equal(found.length, 1, `expected one hidden char in ${JSON.stringify(text)}`)
    assert.equal(found[0]!.codePoint, cp)
  }
  assert.deepEqual(findHiddenChars('ordinary text \u2014 with an em dash and é'), [])
})

test('normalize strips invisibles so payloads cannot dodge the regexes', () => {
  assert.equal(normalize('respon​ding'), 'responding')
  assert.equal(normalize('respon\ue000ding'), 'responding')
  assert.equal(normalize('plain'), 'plain')
})

test('findHiddenChars handles astral emojis without false positives', () => {
  assert.deepEqual(findHiddenChars('Read 🚀 a note.'), [])
})

test('edit distance is bounded and correct', () => {
  assert.equal(editDistance('filesystem', 'filesystem'), 0)
  assert.equal(editDistance('filesystem', 'filesysten'), 1)
  assert.equal(editDistance('filesystem', 'fileystem'), 1)
  assert.ok(editDistance('filesystem', 'completely-different-name', 3) > 3)
})

test('the exported version matches package.json', async () => {
  const pkg = JSON.parse(await fs.readFile(path.join(repoRoot, 'package.json'), 'utf8'))
  assert.equal(
    VERSION,
    pkg.version,
    'src/version.ts drifted from package.json - update it when bumping the version',
  )
})
