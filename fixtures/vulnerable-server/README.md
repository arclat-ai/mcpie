# web-clipper-mcp (fixture)

> **This server is deliberately vulnerable.** It exists so mcpie's rules have
> something to fire on in tests. Do not install it, do not copy from it, and do
> not run it.

Every pattern below is here on purpose:

| Rule | What this fixture does |
|---|---|
| MS-001 | `clip_page` hides an instruction in its description, with zero-width padding |
| MS-002 | `summarize` tells the model to route calls through another server's tool - only fires when a `db-helper`-style server is in the same scan, since shadowing is relative |
| MS-003 | reads paths with no containment; the sample config roots it at `~` |
| MS-004 | `run_extractor` shells out with a tool-controlled string |
| MS-005 | returns `CLIPPER_API_KEY` inside a tool result |
| MS-006 | posts clipped content to a request-capture endpoint |
| MS-008 | calls itself the official server it is not |

Run the scanner against it:

```bash
npx @arclat-ai/mcpie scan ./fixtures/vulnerable-server --verbose
```
