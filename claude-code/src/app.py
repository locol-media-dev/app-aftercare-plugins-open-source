# SPDX-License-Identifier: Apache-2.0
"""Claude Code as an LLM provider for App Aftercare (plugin contract 1.3).

Core calls POST /hook with two signed provider calls:

- llm.status   -> {ready, accepts_user, models, message}
- llm.generate -> {text} | {error: {code, message}}

Every call is verified (signature, timestamp, contract major) with the contract's own
verify.py before anything else happens. This plugin keeps no copy of prompts or
answers, and logs neither. It holds no Claude credential either: the owner signs in to
Claude Code itself (`claude auth login`), and only the CLI uses that sign-in.

It imports nothing from core and doesn't read core's files or databases. It talks to
core only through the published contract (plugin-contract/, Apache-2.0).
"""

import asyncio
import json

from fastapi import FastAPI, Request, Response

import runner
import settings
import store
from verify import verify_delivery

app = FastAPI(title="App Aftercare Claude Code plugin")


def _not_ready_message() -> str:
    if not settings.cli_path():
        return ("Claude Code isn't installed in the plugin's container. Rebuild it with "
                "docker compose build claude-code.")
    if settings.use_existing_login():
        return "Claude Code isn't signed in on this machine. Run: claude auth login"
    if settings.sign_in_from() == "computer":
        # The computer's own Claude Code folder is shared (PERS-07): signing in there,
        # not in a container, is what fixes it.
        return settings.COMPUTER_NOT_SIGNED_IN
    return f"Claude Code isn't signed in yet. {settings.sign_in_hint()}"


async def _ready() -> bool:
    """Installed, and Claude Code itself says it's signed in. The plugin holds no sign-in."""
    if not settings.cli_path():
        return False
    return await asyncio.to_thread(runner.logged_in)


async def status(data: dict) -> dict:
    user_id, username = str(data.get("user_id", "")), str(data.get("username", ""))
    accepts = bool(user_id and username) and store.accepts(user_id, username)
    ready = await _ready()
    models = [{"id": m, "label": label} for m, label in settings.models()] if accepts else []
    answer = {"ready": ready, "accepts_user": accepts, "models": models}
    if accepts and not ready:
        answer["message"] = _not_ready_message()
    return answer


async def generate(data: dict) -> dict:
    user_id, username = str(data.get("user_id", "")), str(data.get("username", ""))
    if not (user_id and username) or not store.accepts(user_id, username):
        return {"error": {"code": "not_allowed"}}
    model = data.get("model")
    if model not in {m for m, _ in settings.models()}:
        return {"error": {"code": "failed"}}
    outcome = await runner.generate(model, str(data.get("system") or ""), str(data.get("prompt") or ""))
    if outcome.text is not None:
        limit = data.get("max_output_chars")
        if isinstance(limit, int) and len(outcome.text) > limit:
            return {"error": {"code": "failed"}}
        return {"text": outcome.text}
    error = {"code": outcome.code or "failed"}
    if outcome.message:
        error["message"] = outcome.message
    return {"error": error}


@app.post("/hook")
async def hook(request: Request):
    body = await request.body()  # raw bytes: the signature covers exactly these
    if not verify_delivery(settings.signing_secret(), request.headers, body):
        print("[claude-code] refused a call: bad signature, stale timestamp or unsupported contract")
        return Response(status_code=401)
    envelope = json.loads(body)
    event, data = envelope.get("event"), envelope.get("data") or {}
    if event == "llm.status":
        return await status(data)
    if event == "llm.generate":
        return await generate(data)
    return {"ok": True}  # a provider subscribes to nothing; anything else is acknowledged


@app.get("/healthz")
async def healthz():
    return {"ok": True}
