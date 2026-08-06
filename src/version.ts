/**
 * Kept as a literal rather than read from package.json: the compiled CLI lives
 * in `dist/`, and resolving a sibling manifest at runtime is the kind of thing
 * that breaks the moment somebody bundles the package.
 *
 * Bumped by `npm version`, which is checked by a test against package.json.
 */
export const VERSION = '0.1.1'
