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

## Docs MCP server

`https://docs.theauth.dev/mcp` is a Streamable HTTP MCP server over the documentation site. It covers the Go pages (under `/go/`) and the TypeScript pages. Checked 2026-12-05 with an MCP `initialize` call and `search_the_auth` queries, which returned pages such as `/go/guides/sqlite-storage` and `/go/guides/webauthn-passkeys`. Results mix both languages, so say Go in your question.

Claude Code:

```sh
claude mcp add --transport http theauth-docs https://docs.theauth.dev/mcp
```

Cursor (`.cursor/mcp.json`):

```json
{ "mcpServers": { "theauth-docs": { "url": "https://docs.theauth.dev/mcp" } } }
```

VS Code (`.vscode/mcp.json`):

```json
{ "servers": { "theauth-docs": { "type": "http", "url": "https://docs.theauth.dev/mcp" } } }
```

## Agent skill

[`skills/theauth-go/SKILL.md`](../skills/theauth-go/SKILL.md) is the same text as `llms.txt` with skill front matter. For Claude Code, copy the folder to `.claude/skills/theauth-go` in your project.

## One source

[`llms.txt`](../llms.txt) is the source. [`docs/AGENTS.md`](AGENTS.md) and [`docs/ai-rules/AGENTS.md`](ai-rules/AGENTS.md) are exact copies, the skill holds the same text below its front matter, and tests fail when any of them differs. After editing it:

```sh
cp llms.txt docs/AGENTS.md
cp llms.txt docs/ai-rules/AGENTS.md
{ sed -n '1,5p' skills/theauth-go/SKILL.md; cat llms.txt; } > skill.tmp && mv skill.tmp skills/theauth-go/SKILL.md
```

It holds a quick start, what the library covers, wiring rules and links. The full Go docs are at https://docs.theauth.dev/go. https://docs.theauth.dev/llms.txt had no Go entries on 2026-12-05.

Among other things the rules forbid:

- Logging or committing tokens, secrets or encryption keys.
- Turning a policy error into an allow, or widening a delegation.
- Replacing `RequireAuth` with hand written session checks.

## Limits

- The docs MCP server answers from the documentation site, which can lag the code. `go doc` on your pinned version wins.
- The rule files say how to wire the library and what to avoid. Read the Go docs for options.
