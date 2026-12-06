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

The setup below follows each vendor's documentation as read on 2026-12-05.

### Claude Code

```sh
claude mcp add --transport http theauth-docs https://docs.theauth.dev/mcp
```

### Codex

```sh
codex mcp add theauth-docs --url https://docs.theauth.dev/mcp
```

Or in `~/.codex/config.toml`:

```toml
[mcp_servers.theauth-docs]
url = "https://docs.theauth.dev/mcp"
```

### Cursor

`.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for every project:

```json
{ "mcpServers": { "theauth-docs": { "url": "https://docs.theauth.dev/mcp" } } }
```

Install link, to paste into your browser:

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=theauth-docs&config=eyJ1cmwiOiJodHRwczovL2RvY3MudGhlYXV0aC5kZXYvbWNwIn0%3D
```

### VS Code

[Install in VS Code](https://vscode.dev/redirect?url=vscode%3Amcp%2Finstall%3F%257B%2522name%2522%253A%2522theauth-docs%2522%252C%2522type%2522%253A%2522http%2522%252C%2522url%2522%253A%2522https%253A%252F%252Fdocs.theauth.dev%252Fmcp%2522%257D), or add `.vscode/mcp.json`:

```json
{ "servers": { "theauth-docs": { "type": "http", "url": "https://docs.theauth.dev/mcp" } } }
```

### Antigravity

`.agents/mcp_config.json` in the workspace, or `~/.gemini/config/mcp_config.json` for every project:

```json
{ "mcpServers": { "theauth-docs": { "serverUrl": "https://docs.theauth.dev/mcp" } } }
```

### Gemini CLI

```sh
gemini mcp add --transport http theauth-docs https://docs.theauth.dev/mcp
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
