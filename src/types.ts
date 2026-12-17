/**
 * Shared vocabulary for the scanner.
 *
 * Everything a rule sees arrives as a `ScanTarget`; everything a rule emits is
 * a `Finding`. Keeping both shapes narrow is what lets rules stay small enough
 * to audit by reading them.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low'

/**
 * How much we trust the detection itself - deliberately separate from severity.
 * A high-severity pattern found with low confidence is a lead, not a verdict.
 */
export type Confidence = 'high' | 'medium' | 'low'

export type RuleCategory =
  | 'prompt-injection'
  | 'permissions'
  | 'code'
  | 'secrets'
  | 'exfiltration'
  | 'supply-chain'

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F'

/** Where a finding lives, as precisely as we can name it. */
export interface FindingLocation {
  /** Absolute path to the file the evidence came from, when it came from a file. */
  file?: string
  /** Path relative to the scan target root - what we print. */
  relFile?: string
  /** 1-indexed line number. */
  line?: number
  /** Logical location inside the MCP surface, e.g. `tools/clip_page`. */
  symbol?: string
}

export interface Finding {
  ruleId: string
  title: string
  category: RuleCategory
  severity: Severity
  confidence: Confidence
  /** One sentence: what was found. */
  message: string
  /** The literal text that tripped the rule, truncated for display. */
  evidence?: string
  location?: FindingLocation
  /** One sentence: what to do about it. */
  remediation: string
}

/** A tool as advertised by a server - the primary prompt-injection surface. */
export interface ToolDef {
  name: string
  description?: string
  inputSchema?: unknown
  /** Where this definition came from: a live handshake or static source parsing. */
  origin: 'live' | 'static'
  /** File the static parser pulled it out of, if static. */
  sourceFile?: string
  sourceLine?: number
}

export interface PromptDef {
  name: string
  description?: string
  origin: 'live' | 'static'
}

export interface ResourceDef {
  uri: string
  name?: string
  description?: string
  origin: 'live' | 'static'
}

/** A source file read off disk, normalized to text with a relative path. */
export interface SourceFile {
  path: string
  relPath: string
  text: string
}

/** How a target got into the scan. */
export type TargetSource = 'config' | 'path' | 'package'

/** A single MCP server, plus everything we managed to collect about it. */
export interface ScanTarget {
  /** Stable identifier used in reports and the lockfile. */
  id: string
  /** Display name - the config key, package name, or directory name. */
  name: string
  source: TargetSource
  /** Config file this server was discovered in, if any. */
  configFile?: string
  /** The client whose config it was (`claude-desktop`, `cursor`, …). */
  client?: string
  /** Launch spec from the config. */
  command?: string
  args?: string[]
  env?: Record<string, string>
  /** Remote servers declare a URL instead of a command. */
  url?: string
  /** Root directory of the server's source, when we have it locally. */
  dir?: string
  /** Package name + version, when the server resolves to a package. */
  packageName?: string
  packageVersion?: string
  tools: ToolDef[]
  prompts: PromptDef[]
  resources: ResourceDef[]
  files: SourceFile[]
  /** Non-fatal problems hit while collecting (unreadable dir, handshake failed). */
  notes: string[]
}

export interface RuleContext {
  target: ScanTarget
  /** Every target in this scan - MS-002 needs to see its neighbours. */
  allTargets: ScanTarget[]
  lockfile?: Lockfile
}

export interface Rule {
  id: string
  title: string
  category: RuleCategory
  /** The severity findings default to; a detector may lower it per-finding. */
  severity: Severity
  /** One paragraph: what attack this detects and why it matters. */
  description: string
  /** What a maintainer should do when it fires. */
  remediation: string
  /** Public write-ups / advisories this rule is derived from. */
  references: string[]
  detect(ctx: RuleContext): Finding[]
}

export interface ServerReport {
  id: string
  name: string
  source: TargetSource
  client?: string
  configFile?: string
  packageName?: string
  packageVersion?: string
  score: number
  grade: Grade
  findings: Finding[]
  notes: string[]
  /** How the tool surface was obtained, for honest reporting. */
  collection: {
    tools: number
    toolsOrigin: 'live' | 'static' | 'none'
    filesScanned: number
  }
}

export interface ScanSummary {
  servers: number
  findings: number
  critical: number
  high: number
  medium: number
  low: number
  /** Lowest grade across all servers - the number a CI gate should read. */
  worstGrade: Grade
}

export interface ScanReport {
  tool: 'mcpie'
  version: string
  generatedAt: string
  summary: ScanSummary
  servers: ServerReport[]
}

/** One locked server's tool surface, hashed so drift is detectable. */
export interface LockEntry {
  id: string
  name: string
  packageName?: string
  packageVersion?: string
  /** sha256 over the canonical tool surface. */
  surfaceHash: string
  /** Per-tool hashes, so we can name *which* tool changed. */
  tools: Record<string, string>
}

export interface Lockfile {
  lockfileVersion: 1
  generatedBy: string
  generatedAt: string
  servers: LockEntry[]
}
