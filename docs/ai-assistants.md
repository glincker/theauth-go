# Using theauth-go with AI coding assistants

Copy the rule file for your tool into your project, then point the assistant at the docs.

```sh
cp docs/ai-rules/AGENTS.md AGENTS.md
```

| Tool | Copy |
|---|---|
| Codex, Cursor, Copilot coding agent, Gemini CLI | `AGENTS.md` to the project root |
| Claude Code | `CLAUDE.md`, appended to your own |
| GitHub Copilot | `copilot-instructions.md` to `.github/copilot-instructions.md` |

`CLAUDE.md` and `copilot-instructions.md` point to `AGENTS.md`, so copy that too. Gemini CLI reads `GEMINI.md` by default: copy `AGENTS.md` to `GEMINI.md`, or set `context.fileName` to `AGENTS.md` in `.gemini/settings.json`.

## One source

[`llms.txt`](../llms.txt) is the source. [`docs/AGENTS.md`](AGENTS.md) and [`docs/ai-rules/AGENTS.md`](ai-rules/AGENTS.md) are exact copies, and a test fails when they differ. After editing it:

```sh
cp llms.txt docs/AGENTS.md
cp llms.txt docs/ai-rules/AGENTS.md
```

It holds a quick start, what the library covers, wiring rules and links. The full Go docs are at https://docs.theauth.dev/go. The TypeScript `llms.txt` and `llms-full.txt` do not cover Go.

Among other things the rules forbid:

- Logging or committing tokens, secrets or encryption keys.
- Turning a policy error into an allow, or widening a delegation.
- Replacing `RequireAuth` with hand written session checks.

## Limits

- The hosted docs MCP server (`https://docs.theauth.dev/mcp`) indexes the TypeScript docs only. No Go docs MCP server is published, so it is not recommended here.
- The rule files say how to wire the library and what to avoid. Read the Go docs for options.
