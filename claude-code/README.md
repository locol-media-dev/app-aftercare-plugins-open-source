# Claude Code plugin (personal edition)

Write your Locol Content AI story ideas, post ideas and drafts with **Claude Code on
your own Claude subscription**, instead of a pay-per-token API key.

Once it's added and signed in, Claude Code is the **default LLM** for your account.
Every button in the web app uses it: story ideas, post ideas, 🚀 Generate Content, the
Content Editor's re-prompt, snippets and Find Your Voice. You don't need an AI
assistant or the MCP interface. You can still choose another LLM in Config Manager →
🤖 LLMs at any time.

- **Edition:** personal (self-hosted, Docker Compose).
- **Story:** PERS-01, in `content-ai-development`.
- **Core:** needs plugin contract **1.3** (LLM providers, CORE-53).
- **Licence:** Apache-2.0 ([LICENSE](./LICENSE)). Claude Code itself is Anthropic's
  software: the image downloads it when you build it, and it isn't included here.

> **How this fits Anthropic's terms:** for a subscription, the permitted path is
> that **you sign in to the unmodified Claude Code binary yourself**, for your own use.
> That's how this plugin works:
> - you run Claude Code's own `claude auth login`, and Claude Code keeps that sign-in;
> - the plugin never sees, stores or forwards a token;
> - it serves exactly one Locol account, yours.
>
> Counsel is still confirming this. Until then, treat the plugin as a preview.

## How it works

```
 Locol web app ──▶ Locol BackEnd ──signed llm.generate──▶ this plugin ──▶ claude -p ──▶ Anthropic
 (any button)      (LLM in use =          (plugin            (own container)   (your subscription)
                    plugin:claude-code/…)  contract 1.3)
```

Core knows nothing about Claude. It knows that an LLM provider plugin, declared in
`plugins.yaml`, can write text. This plugin runs the Claude Code CLI in its **own
container**. That isn't core's container, which can reach every user's database.

Each generation runs `claude -p` once:
- with **no tools**, no MCP servers and no settings files, so a prompt can only be
  answered, never acted on;
- with the prompt on stdin, and nothing kept afterwards.

See [src/runner.py](./src/runner.py) for each choice.

## Add it to your install

1. **Get the plugin next to core's compose file:**
   ```bash
   cd locol-content-ai/deploy/compose            # where docker-compose.yml is
   mkdir -p plugins
   cp -r /path/to/content-ai-plugins-open-source/claude-code plugins/claude-code
   ```
2. **Turn on the override** in that folder's `.env`. On Windows, separate the files
   with `;`:
   ```bash
   COMPOSE_FILE=docker-compose.yml:plugins/claude-code/compose/docker-compose.claude-code.yml
   ```
3. **Build and start:**
   ```bash
   docker compose up -d --build
   ```
   The image downloads Claude Code from Anthropic. A one-off `plugin-init` step creates
   the signing secret core and the plugin share (`data/plugins-secrets/`).
4. **Sign in:**
   ```bash
   docker compose run --rm claude-sign-in
   ```
   This is Claude Code's own `claude auth login`, unchanged. It prints a sign-in link.
   Open it in your browser, sign in with your Claude account, and paste the code back
   into the terminal if it asks. Claude Code keeps the sign-in in
   `data/claude-code/home/`. The plugin never reads it.

That's it. Log in to Locol: **Config Manager → 🤖 LLMs** shows *Claude Haiku (fast)
(in use, provided automatically)* under **Provided by plugins**.

## Who can use it

One subscription belongs to one person, and mustn't be used on behalf of others. So
the plugin writes for **exactly one Locol account**:

- `CLAUDE_PLUGIN_OWNER_USERNAME` in `.env`, if set. It must be one username: a list
  (comma, space or semicolon) is refused, and then nobody is served;
- otherwise, the **first account that uses it** (`data/claude-code/owner-user-id`).
  On a personal install that's you. Delete that file to choose again.

Other accounts on the same install don't see it, and keep their own LLMs.

## Settings

Set these in `.env`, then run `docker compose up -d`.

| Variable | Default | Meaning |
|---|---|---|
| `CLAUDE_PLUGIN_DIR` | `./plugins/claude-code` | Where this folder is, relative to core's compose folder |
| `CLAUDE_PLUGIN_OWNER_USERNAME` | *(empty: the first account)* | The one Locol username it serves |
| `CLAUDE_PLUGIN_MODELS` | `haiku=Claude Haiku (fast),sonnet=Claude Sonnet` | Models offered. The first is the default. Ids are Claude Code's `--model` values |

The plugin's own timeout is `CLAUDE_PLUGIN_TIMEOUT_SECONDS` (160). It must stay below
`timeout_seconds` in [compose/plugins-config/plugins.yaml](./compose/plugins-config/plugins.yaml)
(170).

## When something's wrong

Config Manager shows what the plugin says:

| Message | Fix |
|---|---|
| "Claude Code isn't signed in yet" | `docker compose run --rm claude-sign-in` |
| "isn't signed in, or its sign-in has expired" | the same; no restart needed |
| "usage limit has been reached" | wait for your subscription's limit to reset, or choose another LLM |
| "isn't installed in the plugin's container" | `docker compose build claude-code` |

While Claude Code isn't usable, Locol falls back to *Locol AI Default* and says why.

## Your sign-in

Claude Code keeps your sign-in in `data/claude-code/home/`, as it would in your own home
folder. Anyone with that folder can use your subscription, so never commit or share
`data/`. To sign out:

```bash
docker compose run --rm claude-sign-in claude auth logout
```

You can also end the session from your Claude account settings.

## Development

```bash
uv sync && uv run pytest            # hermetic: no core, no real CLI
```

To run the plugin on a desktop against a local core, using that machine's own Claude
Code sign-in and home folder:

```bash
CLAUDE_PLUGIN_SIGNING_SECRET_FILE=./dev.signing CLAUDE_PLUGIN_DATA_DIR=./dev-data \
CLAUDE_PLUGIN_USE_EXISTING_LOGIN=true \
  uv run uvicorn app:app --app-dir src --host 0.0.0.0 --port 8095
```

`contract/` is a vendored copy of core's `plugin-contract/` ([VENDORED.md](./contract/VENDORED.md)).
The plugin imports nothing from core.

## Limits

- **Drafting is one CLI run per idea, one at a time.** Each takes a few seconds to
  start, so a batch of 25 ideas is slow.
- **Changing the plugin is a code change:** `plugins.yaml` is read once when core
  starts.
- **One `plugins.yaml`:** to run several plugins, merge their entries into one file.
- **Pinned flags:** the flags are checked against Claude Code 2.1.220
  (`CLAUDE_CODE_VERSION` in the [Dockerfile](./Dockerfile)). Re-check them when bumping
  it.
