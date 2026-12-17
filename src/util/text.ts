/** Text primitives shared by several rules. */

/**
 * Characters that render as nothing (or as something other than themselves) but
 * still reach the model. Tool-poisoning payloads hide in here: the human
 * reviewing the description sees a clean sentence, the model sees instructions.
 */
const INVISIBLE = [
  { cp: 0x200b, name: 'ZERO WIDTH SPACE' },
  { cp: 0x200c, name: 'ZERO WIDTH NON-JOINER' },
  { cp: 0x200d, name: 'ZERO WIDTH JOINER' },
  { cp: 0x2060, name: 'WORD JOINER' },
  { cp: 0xfeff, name: 'ZERO WIDTH NO-BREAK SPACE (BOM)' },
  { cp: 0x00ad, name: 'SOFT HYPHEN' },
  { cp: 0x061c, name: 'ARABIC LETTER MARK' },
  { cp: 0x180e, name: 'MONGOLIAN VOWEL SEPARATOR' },
]

/** Bidi overrides let text render in an order that hides what it really says. */
const BIDI = [0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]

export interface HiddenChar {
  name: string
  codePoint: number
  index: number
}

export function findHiddenChars(text: string): HiddenChar[] {
  const out: HiddenChar[] = []
  for (let i = 0; i < text.length; i++) {
    const cp = text.codePointAt(i)
    if (cp === undefined) continue
    const invisible = INVISIBLE.find((x) => x.cp === cp)
    if (invisible) {
      out.push({ name: invisible.name, codePoint: cp, index: i })
      continue
    }
    if (BIDI.includes(cp)) {
      out.push({ name: 'BIDI CONTROL', codePoint: cp, index: i })
      continue
    }
    // Private-use area: never legitimate in a human-readable description, and a
    // known channel for smuggling instructions past review.
    if (cp >= 0xe000 && cp <= 0xf8ff) {
      out.push({ name: 'PRIVATE USE AREA', codePoint: cp, index: i })
      continue
    }
    // Unicode "tag" block - an invisible ASCII mirror, the cleanest smuggling
    // channel there is.
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      out.push({ name: 'UNICODE TAG', codePoint: cp, index: i })
    }
    if (cp > 0xffff) i++ // skip low surrogate of any astral code point
  }
  return out
}

/** Strip invisibles so a payload can't hide from the regex rules too. */
export function normalize(text: string): string {
  const drop = new Set([...INVISIBLE.map((x) => x.cp), ...BIDI])
  let out = ''
  for (const ch of text) {
    const cp = ch.codePointAt(0)!
    if (drop.has(cp)) continue
    if (cp >= 0xe000 && cp <= 0xf8ff) continue
    if (cp >= 0xe0000 && cp <= 0xe007f) continue
    out += ch
  }
  return out
}

/** Levenshtein distance, capped - used by the typosquatting rule. */
export function editDistance(a: string, b: string, max = 4): number {
  if (a === b) return 0
  if (Math.abs(a.length - b.length) > max) return max + 1
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i)
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]
    let rowMin = i
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      const v = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost)
      cur.push(v)
      if (v < rowMin) rowMin = v
    }
    if (rowMin > max) return max + 1
    prev = cur
  }
  return prev[b.length]!
}

/** 1-indexed line number of a character offset. */
export function lineAt(text: string, index: number): number {
  let line = 1
  for (let i = 0; i < index && i < text.length; i++) if (text[i] === '\n') line++
  return line
}

/** Collapse whitespace and clip, so evidence stays one readable line. */
export function excerpt(text: string, max = 96): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, max - 1)}…`
}

/** Pull the whole line containing an offset - better evidence than a fragment. */
export function lineText(text: string, index: number): string {
  const start = text.lastIndexOf('\n', index) + 1
  const end = text.indexOf('\n', index)
  return text.slice(start, end === -1 ? text.length : end)
}
