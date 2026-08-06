import type { Rule } from '../types.js'
import { ms001ToolPoisoning } from './ms001-tool-poisoning.js'
import { ms002CrossServerShadowing } from './ms002-cross-server-shadowing.js'
import { ms003FilesystemScope } from './ms003-filesystem-scope.js'
import { ms004CommandExecution } from './ms004-command-execution.js'
import { ms005CredentialExposure } from './ms005-credential-exposure.js'
import { ms006SuspiciousEgress } from './ms006-suspicious-egress.js'
import { ms007RugPull } from './ms007-rug-pull.js'
import { ms008Typosquatting } from './ms008-typosquatting.js'

/** Every rule, in ID order. Adding one here is all it takes to ship it. */
export const rules: Rule[] = [
  ms001ToolPoisoning,
  ms002CrossServerShadowing,
  ms003FilesystemScope,
  ms004CommandExecution,
  ms005CredentialExposure,
  ms006SuspiciousEgress,
  ms007RugPull,
  ms008Typosquatting,
]

export function ruleById(id: string): Rule | undefined {
  return rules.find((r) => r.id.toLowerCase() === id.toLowerCase())
}

export {
  ms001ToolPoisoning,
  ms002CrossServerShadowing,
  ms003FilesystemScope,
  ms004CommandExecution,
  ms005CredentialExposure,
  ms006SuspiciousEgress,
  ms007RugPull,
  ms008Typosquatting,
}
