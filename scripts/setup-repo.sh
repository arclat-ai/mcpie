#!/usr/bin/env bash
#
# One-shot GitHub repo configuration: description, homepage, and topics.
#
# GitHub stores these server-side, not in the repo, so they cannot live in a
# committed file — this script is the closest thing to version-controlling them.
# Re-running it is safe and idempotent.
#
#   gh auth login
#   bash scripts/setup-repo.sh [owner/repo]

set -euo pipefail

REPO="${1:-arclat-ai/mcpie}"

DESCRIPTION="Security scanner for MCP servers — npm audit for the Model Context Protocol. Finds tool poisoning, over-broad permissions, credential exposure and rug pulls. Zero dependencies."
HOMEPAGE="https://mcpie.arclat.com"

TOPICS=(
  mcp
  model-context-protocol
  security
  security-tools
  security-scanner
  static-analysis
  prompt-injection
  tool-poisoning
  supply-chain-security
  ai-security
  llm-security
  ai-agents
  claude
  cli
  sarif
  devsecops
  typescript
  nodejs
  appsec
  vulnerability-scanner
)

echo "Configuring $REPO…"

gh repo edit "$REPO" \
  --description "$DESCRIPTION" \
  --homepage "$HOMEPAGE" \
  --enable-issues \
  --enable-wiki=false \
  --enable-projects=false \
  --allow-update-branch \
  --delete-branch-on-merge

# --add-topic replaces nothing, so this is safe to re-run.
for topic in "${TOPICS[@]}"; do
  gh repo edit "$REPO" --add-topic "$topic"
done

echo
echo "Done. Remaining manual steps (GitHub does not expose these to gh):"
echo "  1. Settings → Security → enable private vulnerability reporting"
echo "  2. Settings → Branches → protect main, require the CI check"
echo
echo "On npmjs.com (no NPM_TOKEN needed — publish.yml uses trusted publishing):"
echo "  3. @arclat-ai/mcpie → Settings → Trusted Publisher →"
echo "     repository $REPO, workflow 'publish.yml'"
