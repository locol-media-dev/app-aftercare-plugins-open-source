# Claude Code plugin (personal edition)

Write your App Aftercare story ideas, post ideas and drafts with **Claude Code on
your own Claude subscription**, instead of a pay-per-token API key.

Once it's added and signed in, Claude Code is the **default LLM** for your account.
Every button in the web app uses it: story ideas, post ideas, 🚀 Generate Content, the
Content Editor's re-prompt, snippets and Find Your Voice. You don't need an AI
assistant or the MCP interface. You can still choose another LLM in Config Manager →
🤖 LLMs at any time.

- **Edition:** personal (self-hosted, Docker Compose).
- **Stories:** PERS-01 (the plugin), PERS-07 (use your computer's sign-in) and PERS-08
  (signing in inside the container), in `app-aftercare-development`.
- **Core:** needs plugin contract **1.3** (LLM providers, CORE-53).
- **Licence:** Apache-2.0 ([LICENSE](./LICENSE)). Claude Code itself is Anthropic's
  software: the image downloads it when you build it, and it isn't included here.

> **How this fits Anthropic's terms:** for a subscription, the permitted path is
> that **you sign in to the unmodified Claude Code binary yourself**, for your own use.
> That's how this plugin works:
> - you run Claude Code's own `claude auth login`, and Claude Code keeps that sign-in;
> - the plugin never sees, stores or forwards a token;
> - it serves exactly one App Aftercare account, yours.
>
> Counsel is still confirming this. Until then, treat the plugin as a preview.

## How it works

```
 App Aftercare web app ──▶ App Aftercare BackEnd ──signed llm.generate──▶ this plugin ──▶ claude -p ──▶ Anthropic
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

**The easy way (PERS-09):**
1. Download the App Aftercare release **with plugins**
   (`app-aftercare-<version>-plugins-<version>.zip`).
2. Extract it and run its installer: `powershell -ExecutionPolicy Bypass -File
   install.ps1` (Windows), or `bash install.sh` (Linux, Mac).
3. Say yes to this plugin.

The installer:
- asks which App Aftercare username should use your subscription;
- builds the image on your computer, and starts everything;
- then runs [setup/after-start](./setup/after-start.sh), which signs you in once:
  - it does nothing if Claude Code is already signed in (and leaves an empty marker,
    `data/claude-code/signed-in-before`, so a later run can tell "signed out since" from
    "never signed in": PERS-18);
  - on Windows and Linux, it offers your computer's Claude Code sign-in if you have
    one;
  - otherwise it signs you in inside the container (see [Sign in](#sign-in) for both).

The installer itself comes with core. It reads this folder's
[aftercare-install.yaml](./aftercare-install.yaml).

**Running the installer again**, or rebuilding the image, doesn't sign you out. See
[Your sign-in](#your-sign-in).

### Adding it by hand

1. **Get the plugin next to core's compose file:**
   ```bash
   cd app-aftercare/deploy/compose            # where docker-compose.yml is
   mkdir -p plugins
   cp -r /path/to/app-aftercare-plugins-open-source/claude-code plugins/claude-code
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
4. **Sign in**, one of two ways (see [Sign in](#sign-in) below):
   - **Windows or Linux, and you use Claude Code on this computer:** share the sign-in
     you already have. Nothing to paste.
   - **On a Mac, or you don't use Claude Code on this computer:** sign in inside the
     container.

That's it. Log in to App Aftercare: **Config Manager → 🤖 LLMs** shows *Claude Haiku (fast)
(in use, provided automatically)* under **Provided by plugins**.

## Sign in

### Use your computer's sign-in (Windows and Linux, recommended)

If Claude Code is installed and signed in on this computer, App Aftercare can use that sign-in.
You don't sign in again, and you don't paste anything.

From core's compose folder (where `docker-compose.yml` is):

- **Windows** (PowerShell):
  ```powershell
  powershell -ExecutionPolicy Bypass -File plugins\claude-code\setup\use-computer-sign-in.ps1
  ```
- **Linux:**
  ```bash
  plugins/claude-code/setup/use-computer-sign-in.sh
  ```

The script:
1. asks Claude Code on this computer whether it's signed in;
2. tells you what it will share, and asks first;
3. adds two lines to `.env` (`CLAUDE_SIGN_IN_FOLDER`, `CLAUDE_PLUGIN_SIGN_IN_FROM`);
4. restarts the plugin and checks that Claude Code in App Aftercare's container sees the
   sign-in.

Config Manager shows Claude in use within a minute.

**What it shares.** App Aftercare's Claude Code container gets your whole Claude Code folder
(`~/.claude`, or `%USERPROFILE%\.claude` on Windows). That's where Claude Code keeps its
sign-in, but it also holds your Claude Code history and settings.
- The plugin never opens anything in it. Only Claude Code does.
- Every run has no tools, so a prompt can't make Claude Code read those files.
- The container has no published port; only App Aftercare's BackEnd can call it, with signed
  calls.
- Still, anything that can read that container could read the folder. If that's not
  OK for you, sign in inside the container instead.

**Good to know:**
- Signing out of Claude Code on this computer signs App Aftercare out too. Sign in again and
  App Aftercare notices within a minute, without a restart.
- Your own Claude Code settings (`CLAUDE.md`, hooks, MCP servers) don't affect what App Aftercare
  writes: the plugin runs Claude Code with `--safe-mode`, project settings only, and no
  tools or MCP.
- **Linux:** App Aftercare's container runs as user ID 1000, and Claude Code keeps its sign-in
  readable by its owner only. So sharing works when your user ID is 1000 (`id -u`),
  which is usual for the first user on a machine. If it isn't, the script says so.
- To stop sharing, run the script again with `-Undo` (Windows) or `--undo` (Linux).

### Sign in inside the container (Mac, or as a fallback)

On a Mac, Claude Code keeps its sign-in in the Keychain, which a container can't reach.
So you sign in to the Claude Code inside App Aftercare's container, once.

1. **Run**, from core's compose folder:
   ```bash
   docker compose run --rm claude-sign-in
   ```
   This is Claude Code's own `claude auth login`, unchanged.
2. **Open the link it prints.** Cmd+click (Mac) or Ctrl+click it, or copy it into your
   browser. The container can't open a browser for you.
3. **Sign in to Claude** in the browser, and click **Authorize**.
4. **Copy the code** on the page that follows (its **Copy Code** button).
5. **Paste it into the terminal once, then press Enter.** The code may not appear on
   screen. That's normal: don't paste it a second time.
6. **Wait for "Login successful."** The command then ends.

How to paste in your terminal:

| Terminal | Paste with |
|---|---|
| Mac Terminal, iTerm2 | Cmd+V |
| Windows PowerShell, Windows Terminal | right-click, or Ctrl+Shift+V (Ctrl+V in newer versions) |
| Git Bash on Windows | it can't pass a paste to Docker. Put `winpty` in front: `winpty docker compose run --rm claude-sign-in`, or use PowerShell |
| Linux terminals | Ctrl+Shift+V |

**Check it worked:**
```bash
docker compose run --rm claude-sign-in claude auth status
```
It says whether Claude Code is signed in. Config Manager shows Claude in use within a
minute.

Claude Code keeps this sign-in in `data/claude-code/home/`. The plugin never reads it.

## Who can use it

One subscription belongs to one person, and mustn't be used on behalf of others. So
the plugin writes for **exactly one App Aftercare account**:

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
| `CLAUDE_PLUGIN_OWNER_USERNAME` | *(empty: the first account)* | The one App Aftercare username it serves |
| `CLAUDE_PLUGIN_MODELS` | `haiku=Claude Haiku (fast),sonnet=Claude Sonnet` | Models offered. The first is the default. Ids are Claude Code's `--model` values |
| `CLAUDE_SIGN_IN_FOLDER` | *(empty: the container's own, `data/claude-code/home/.claude`)* | The Claude Code folder whose sign-in App Aftercare uses. The setup script sets it to your computer's. An absolute path |
| `CLAUDE_PLUGIN_SIGN_IN_FROM` | `container` | `computer` when `CLAUDE_SIGN_IN_FOLDER` is your computer's folder. It only changes what Config Manager tells you to do when Claude Code isn't signed in |

The plugin's own timeout is `CLAUDE_PLUGIN_TIMEOUT_SECONDS` (160). It must stay below
`timeout_seconds` in [compose/plugins-config/plugins.yaml](./compose/plugins-config/plugins.yaml)
(170).

## When something's wrong

Config Manager shows what the plugin says:

| Message | Fix |
|---|---|
| "Claude Code isn't signed in yet" | sign in ([Sign in](#sign-in)) |
| "Claude Code on this computer isn't signed in" | run `claude` on your computer and sign in; App Aftercare notices within a minute |
| "isn't signed in, or its sign-in has expired" | sign in again the way you did before; no restart needed |
| "Invalid code", or nothing happens after Enter (signing in inside the container) | run the command again for a fresh link and code. Codes work once and expire quickly, and two pastes make one wrong code |
| The terminal ignores keys and pastes (Git Bash) | `winpty docker compose run --rm claude-sign-in`, or use PowerShell |
| Your computer's sign-in works, but App Aftercare's container says it isn't signed in after Claude Code updated itself | rebuild the plugin with a newer `CLAUDE_CODE_VERSION` in the [Dockerfile](./Dockerfile): the container's copy may not read a newer sign-in |
| "usage limit has been reached" | wait for your subscription's limit to reset, or choose another LLM |
| "isn't installed in the plugin's container" | `docker compose build claude-code` |

While Claude Code isn't usable, App Aftercare falls back to *App Aftercare Default* and says why.

## Your sign-in

- **Signed in inside the container:** Claude Code keeps the sign-in in
  `data/claude-code/home/`, as it would in your own home folder. Anyone with that folder
  can use your subscription, so never commit or share `data/`. To sign out:
  ```bash
  docker compose run --rm claude-sign-in claude auth logout
  ```
- **Sharing your computer's sign-in:** sign out of Claude Code on your computer
  (`claude auth logout`), and App Aftercare stops using Claude too. To stop sharing but stay
  signed in on your computer, run the setup script with `-Undo` / `--undo`.

You can also end the session from your Claude account settings.

**What keeps the sign-in, and what loses it** (PERS-10). The sign-in is a file Claude
Code keeps in `data/claude-code/home/` (or your computer's Claude Code folder), never in
the image.

These **keep** it:
- `docker compose build --no-cache claude-code`, and any other rebuild;
- `docker compose down` / `up -d`, and restarts;
- re-running the installer: it says "Claude Code is signed in. Nothing to do.";
- upgrading with the installer's `-From` / `--from`, which moves `data/` across.

These **lose** it:
- signing out (`claude-sign-in claude auth logout`, or on your computer when its
  sign-in is shared);
- ending the session in your Claude account;
- deleting `data/claude-code/home/`;
- a **lower** `CLAUDE_CODE_VERSION`: an older Claude Code may not read a sign-in a newer
  one wrote. Never lower it. Raising it is fine.

If a refresh finds Claude Code signed out, the installer says which of these is likely
and offers to sign in again.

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
