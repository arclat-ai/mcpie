/**
 * A 40-line stand-in for chalk. mcpie ships with zero runtime dependencies so
 * that `npx @arclat-ai/mcpie` installs one package and nothing else — a security tool that
 * drags in a dependency tree is arguing against itself.
 */

const ESC = '\u001b'

function supportsColor(): boolean {
  const noColor = process.env.NO_COLOR
  const force = process.env.FORCE_COLOR
  if (noColor !== undefined && noColor !== '') return false
  if (force !== undefined && force !== '' && force !== '0') return true
  if (!process.stdout.isTTY) return false
  if (process.platform === 'win32') return true
  const term = process.env.TERM ?? ''
  return term !== '' && term !== 'dumb'
}

export const colorEnabled = supportsColor()

function wrap(open: number, close: number) {
  return (s: string) => (colorEnabled ? `${ESC}[${open}m${s}${ESC}[${close}m` : s)
}

export const c = {
  bold: wrap(1, 22),
  dim: wrap(2, 22),
  italic: wrap(3, 23),
  underline: wrap(4, 24),
  red: wrap(31, 39),
  green: wrap(32, 39),
  yellow: wrap(33, 39),
  blue: wrap(34, 39),
  magenta: wrap(35, 39),
  cyan: wrap(36, 39),
  gray: wrap(90, 39),
  /** mcpie's brand orange, as a 256-colour approximation. */
  orange: (s: string) => (colorEnabled ? `${ESC}[38;5;208m${s}${ESC}[39m` : s),
}

const ANSI_RE = new RegExp(`${ESC}\\[[0-9;]*m`, 'g')

/** Visible width, ignoring ANSI escapes — needed to pad table columns. */
export function width(s: string): number {
  return s.replace(ANSI_RE, '').length
}

export function stripAnsi(s: string): string {
  return s.replace(ANSI_RE, '')
}

export function padEnd(s: string, len: number): string {
  const pad = len - width(s)
  return pad > 0 ? s + ' '.repeat(pad) : s
}
