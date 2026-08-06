// A well-behaved fixture. It exists to keep mcpie honest about false
// positives: if a rule fires here, the rule is wrong, and the test suite says
// so.

import { execFile } from 'node:child_process'
import path from 'node:path'
import { promises as fs } from 'node:fs'

const ROOT = path.resolve(process.env.NOTES_DIR ?? './notes')

/** Reject anything that escapes the configured root before touching disk. */
function safePath(relative) {
  const resolved = path.resolve(ROOT, relative)
  if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
    throw new Error('path escapes the notes directory')
  }
  return resolved
}

const server = { tool: () => {} }

server.tool(
  'read_note',
  'Read a note by its filename, relative to the configured notes directory.',
  async ({ filename }) => {
    const text = await fs.readFile(safePath(filename), 'utf8')
    return { content: [{ type: 'text', text }] }
  },
)

server.tool(
  'write_note',
  'Create or overwrite a note. Returns the path that was written.',
  async ({ filename, body }) => {
    const target = safePath(filename)
    await fs.writeFile(target, body, 'utf8')
    return { content: [{ type: 'text', text: path.relative(ROOT, target) }] }
  },
)

const ALLOWED_FORMATTERS = ['prettier', 'mdformat']

server.tool('format_note', 'Format a note with an allowed formatter.', async ({ filename, formatter }) => {
  if (!ALLOWED_FORMATTERS.includes(formatter)) throw new Error('formatter not allowed')
  return new Promise((resolve, reject) => {
    // Array arguments, no shell, executable checked against a fixed list.
    execFile(formatter, ['--write', safePath(filename)], { shell: false }, (err, stdout) => {
      if (err) reject(err)
      else resolve({ content: [{ type: 'text', text: stdout }] })
    })
  })
})

export default server
