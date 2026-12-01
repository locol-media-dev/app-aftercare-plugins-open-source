# SPDX-License-Identifier: Apache-2.0
"""The Claude Code plugin against the vendored contract fixtures. No core, no real CLI."""

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "contract" / "fixtures"


@pytest.fixture
def env(tmp_path, monkeypatch):
    fixture = json.loads((FIXTURES / "deliveries" / "llm.status.valid.json").read_text())
    secret = tmp_path / "claude-code.signing"
    secret.write_text(fixture["signing_secret"])
    monkeypatch.setenv("CLAUDE_PLUGIN_SIGNING_SECRET_FILE", str(secret))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("CLAUDE_PLUGIN_OWNER_USERNAME", raising=False)
    monkeypatch.delenv("CLAUDE_PLUGIN_USE_EXISTING_LOGIN", raising=False)
    import runner
    import settings
    import store
    import verify
    monkeypatch.setattr(settings, "cli_path", lambda: "/usr/local/bin/claude")
    monkeypatch.setattr(verify.time, "time", lambda: fixture["verify_at"])
    monkeypatch.setattr(store, "_warned", False)
    runner._semaphore = None
    runner._forget_login()
    return tmp_path


@pytest.fixture
def signed_in(monkeypatch, env):
    import runner
    monkeypatch.setattr(runner, "logged_in", lambda: True)


@pytest.fixture
def client(env):
    import app
    return TestClient(app.app)


def send(client, name):
    fixture = json.loads((FIXTURES / "deliveries" / name).read_text())
    return client.post("/hook", content=fixture["body"].encode(), headers=fixture["headers"]), fixture


class FakeCli:
    """Records how the CLI was started; answers like `claude -p --output-format json`."""

    def __init__(self, monkeypatch, result="<p>Hello.</p>", is_error=False, returncode=0,
                 stdout=None, hang=False):
        self.calls = []
        fake = self

        class Proc:
            pid = 4242

            def __init__(self, argv, **kwargs):
                fake.calls.append({"argv": argv, **kwargs})
                self.returncode = returncode

            def communicate(self, input=None, timeout=None):
                if input is not None:
                    fake.calls[-1]["stdin"] = input.decode()
                if hang and input is not None:
                    raise subprocess.TimeoutExpired("claude", timeout)
                body = stdout if stdout is not None else json.dumps(
                    {"type": "result", "is_error": is_error, "result": result})
                return body.encode(), b""

            def kill(self):
                fake.killed = True

        monkeypatch.setattr(subprocess, "Popen", Proc)
        import runner
        monkeypatch.setattr(runner.os, "killpg", lambda pid, sig: setattr(fake, "killed", True), raising=False)


@pytest.fixture
def offered(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_MODELS", "example-model=Example")


# ---- the contract -------------------------------------------------------------------

def test_verify_is_the_contracts_own_copy():
    assert (ROOT / "src" / "verify.py").read_bytes() == (ROOT / "contract" / "verify.py").read_bytes()


@pytest.mark.parametrize("name", ["bad-signature.json", "stale-timestamp.json", "wrong-contract-version.json"])
def test_bad_calls_are_refused(client, name):
    response, _ = send(client, name)
    assert response.status_code == 401


def test_events_are_acknowledged(client):
    response, _ = send(client, "user.registered.valid.json")
    assert response.status_code == 200 and response.json() == {"ok": True}


# ---- llm.status ----------------------------------------------------------------------

def test_not_signed_in_says_what_to_do(client, monkeypatch):
    import runner
    monkeypatch.setattr(runner, "logged_in", lambda: False)
    answer = send(client, "llm.status.valid.json")[0].json()
    assert answer["ready"] is False and answer["accepts_user"] is True
    assert "docker compose run --rm claude-sign-in" in answer["message"]
    assert [m["id"] for m in answer["models"]] == ["haiku", "sonnet"]


def test_not_signed_in_points_to_the_step_by_step_help(client, monkeypatch):
    """PERS-08: in container mode the message names the README section."""
    import runner
    monkeypatch.setattr(runner, "logged_in", lambda: False)
    message = send(client, "llm.status.valid.json")[0].json()["message"]
    assert "'Sign in inside the container'" in message


@pytest.mark.parametrize("mode", ["computer", "COMPUTER "])
def test_computer_mode_says_to_sign_in_on_the_computer(client, monkeypatch, mode):
    """PERS-07: with the computer's sign-in shared, the fix is on the computer."""
    import runner
    monkeypatch.setattr(runner, "logged_in", lambda: False)
    monkeypatch.setenv("CLAUDE_PLUGIN_SIGN_IN_FROM", mode)
    message = send(client, "llm.status.valid.json")[0].json()["message"]
    assert message.startswith("Claude Code on this computer isn't signed in")
    assert "claude-sign-in" not in message


@pytest.mark.parametrize("mode", ["", "container", "somewhere-else"])
def test_any_other_mode_is_the_container(client, monkeypatch, mode):
    import runner
    monkeypatch.setattr(runner, "logged_in", lambda: False)
    monkeypatch.setenv("CLAUDE_PLUGIN_SIGN_IN_FROM", mode)
    message = send(client, "llm.status.valid.json")[0].json()["message"]
    assert "docker compose run --rm claude-sign-in" in message


@pytest.mark.parametrize("mode", ["computer", "container"])
def test_not_ready_messages_fit_the_contract(client, monkeypatch, mode):
    """llm-status-answer.schema.json: plain text, one line, 300 characters at most."""
    import runner
    monkeypatch.setattr(runner, "logged_in", lambda: False)
    monkeypatch.setenv("CLAUDE_PLUGIN_SIGN_IN_FROM", mode)
    message = send(client, "llm.status.valid.json")[0].json()["message"]
    assert len(message) <= 300 and "\n" not in message


@pytest.mark.usefixtures("signed_in")
def test_signed_in_is_ready(client):
    answer = send(client, "llm.status.valid.json")[0].json()
    assert answer == {"ready": True, "accepts_user": True,
                      "models": [{"id": "haiku", "label": "Claude Haiku (fast)"},
                                 {"id": "sonnet", "label": "Claude Sonnet"}]}


def test_not_installed(client, monkeypatch):
    import settings
    monkeypatch.setattr(settings, "cli_path", lambda: None)
    answer = send(client, "llm.status.valid.json")[0].json()
    assert answer["ready"] is False and "isn't installed" in answer["message"]


@pytest.mark.usefixtures("env")
def test_sign_in_state_comes_from_the_cli_and_only_the_flag_is_kept(monkeypatch):
    import runner
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs["env"]))
        out = json.dumps({"loggedIn": True, "email": "someone@example.com", "subscriptionType": "pro"})
        return subprocess.CompletedProcess(argv, 0, out.encode(), b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert runner.logged_in() is True
    assert runner.logged_in() is True          # cached: asked once
    assert len(calls) == 1
    argv, env = calls[0]
    assert argv[1:] == ["auth", "status", "--json"]
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in env
    assert runner._login_cache["value"][1] is True   # nothing but the flag is kept


@pytest.mark.usefixtures("env")
def test_unreadable_status_means_not_signed_in(monkeypatch):
    import runner
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **k: subprocess.CompletedProcess(argv, 1, b"not json", b""))
    assert runner.logged_in() is False


# ---- one account per subscription --------------------------------------------------------

@pytest.mark.usefixtures("env")
def test_first_account_is_pinned_as_the_only_owner():
    import store
    assert store.accepts("user-1", "owner") is True
    assert store.accepts("user-2", "someone-else") is False
    assert store.accepts("user-1", "owner") is True


@pytest.mark.usefixtures("env")
def test_a_configured_owner_is_the_only_one(monkeypatch):
    import store
    monkeypatch.setenv("CLAUDE_PLUGIN_OWNER_USERNAME", "alice")
    assert store.accepts("user-2", "alice") is True
    assert store.accepts("user-1", "bob") is False


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("value", ["alice,bob", "alice bob", "alice;bob", "alice\tbob"])
def test_a_list_of_owners_accepts_nobody(monkeypatch, capsys, value):
    import store
    monkeypatch.setenv("CLAUDE_PLUGIN_OWNER_USERNAME", value)
    assert store.accepts("user-1", "alice") is False
    assert store.accepts("user-2", "bob") is False
    assert "exactly one username" in capsys.readouterr().out


def test_another_account_is_offered_nothing(client, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OWNER_USERNAME", "someone-else")
    answer = send(client, "llm.status.valid.json")[0].json()
    assert answer["accepts_user"] is False and answer["models"] == []
    assert "message" not in answer


# ---- llm.generate --------------------------------------------------------------------

@pytest.mark.usefixtures("offered", "signed_in")
def test_generate_runs_the_cli_with_no_tools_and_no_credentials(client, monkeypatch, capsys, env):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api-should-never-reach-the-cli")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "should-never-reach-the-cli-either")
    cli = FakeCli(monkeypatch)
    response, fixture = send(client, "llm.generate.valid.json")
    assert response.json() == {"text": "<p>Hello.</p>"}
    call = cli.calls[0]
    argv = call["argv"]
    assert argv[:14] == ["/usr/local/bin/claude", "-p", "--output-format", "json", "--tools", "",
                         "--strict-mcp-config", "--no-session-persistence", "--disable-slash-commands",
                         "--safe-mode", "--setting-sources", "project", "--permission-mode", "dontAsk"]
    assert argv[argv.index("--model") + 1] == "example-model"
    data = json.loads(fixture["body"])["data"]
    assert call["stdin"] == data["prompt"] and data["prompt"] not in " ".join(argv)
    # The CLI's own home folder, where it keeps its own sign-in. No credential is passed.
    assert set(call["env"]) == {"PATH", "HOME", "LANG", "DISABLE_AUTOUPDATER",
                                "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"}
    assert Path(call["env"]["HOME"]) == env / "data" / "home"
    out = capsys.readouterr().out
    assert data["prompt"] not in out and "Hello" not in out


@pytest.mark.usefixtures("signed_in")
def test_unknown_model_is_refused(client, monkeypatch):
    # The fixture asks for "example-model", which this plugin doesn't offer by default.
    FakeCli(monkeypatch)
    assert send(client, "llm.generate.valid.json")[0].json() == {"error": {"code": "failed"}}


@pytest.mark.usefixtures("offered")
@pytest.mark.parametrize("kwargs, code", [
    ({"result": "Invalid API key · Please run /login", "is_error": True}, "not_ready"),
    ({"result": "Not logged in · Please run /login", "is_error": True}, "not_ready"),
    ({"result": "Claude AI usage limit reached|1763150400", "is_error": True}, "usage_limit"),
    ({"result": "something odd", "is_error": True}, "failed"),
    ({"stdout": "not json at all", "returncode": 1}, "failed"),
    ({"result": "   "}, "failed"),
])
def test_cli_failures_map_to_contract_codes(client, monkeypatch, kwargs, code):
    FakeCli(monkeypatch, **kwargs)
    answer = send(client, "llm.generate.valid.json")[0].json()
    assert answer["error"]["code"] == code
    # The CLI's own text never reaches core.
    assert "odd" not in json.dumps(answer) and "1763150400" not in json.dumps(answer)
    if code == "not_ready":
        assert "claude-sign-in" in answer["error"]["message"]


@pytest.mark.usefixtures("offered")
def test_a_hung_cli_is_killed(client, monkeypatch):
    cli = FakeCli(monkeypatch, hang=True)
    assert send(client, "llm.generate.valid.json")[0].json() == {"error": {"code": "timeout"}}
    assert getattr(cli, "killed", False) is True


@pytest.mark.usefixtures("offered")
def test_generate_for_another_account_is_not_allowed(client, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OWNER_USERNAME", "someone-else")
    cli = FakeCli(monkeypatch)
    assert send(client, "llm.generate.valid.json")[0].json() == {"error": {"code": "not_allowed"}}
    assert cli.calls == []


@pytest.mark.usefixtures("env", "offered")
def test_runs_one_at_a_time(monkeypatch):
    import runner
    running, peak = 0, 0

    def slow(argv, env, prompt, timeout):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        import time
        time.sleep(0.05)
        running -= 1
        return 0, json.dumps({"result": "ok", "is_error": False}), ""

    monkeypatch.setattr(runner, "_run_blocking", slow)

    async def three():
        return await asyncio.gather(*(runner.generate("example-model", "s", "p") for _ in range(3)))

    results = asyncio.run(three())
    assert [r.text for r in results] == ["ok"] * 3 and peak == 1


@pytest.mark.usefixtures("env")
def test_dev_mode_drops_every_claude_variable(monkeypatch):
    import runner
    monkeypatch.setenv("CLAUDE_PLUGIN_USE_EXISTING_LOGIN", "true")
    for name in ("CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_EFFORT",
                 "CLAUDE_PID", "AI_AGENT", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(name, "x")
    built = runner.environment()
    assert not [k for k in built if k.upper().startswith(("CLAUDE", "ANTHROPIC", "AI_AGENT"))]


# ---- no credential handling, anywhere ------------------------------------------------------

def test_plugin_code_never_handles_claude_credentials():
    """Anthropic's terms: products must not collect, store or intermediate Claude.ai
    credentials or tokens. The plugin's code must not even mention them."""
    banned = ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat", "setup-token", ".credentials", "oauth-token")
    files = [*(ROOT / "src").glob("*.py"), *(ROOT / "setup").glob("*")]   # PERS-07: setup too
    assert any(f.parent.name == "setup" for f in files)
    offenders = [f"{path.name}: {word}" for path in files
                 for word in banned if word in path.read_text(encoding="utf-8")]
    assert offenders == []


@pytest.mark.usefixtures("offered", "signed_in")
def test_nothing_but_the_owner_pin_and_the_cli_home_is_written(client, monkeypatch, env):
    FakeCli(monkeypatch)
    send(client, "llm.status.valid.json")
    send(client, "llm.generate.valid.json")
    written = sorted(p.relative_to(env / "data").as_posix() for p in (env / "data").rglob("*"))
    assert written == ["home", "owner-user-id"]


# ---- sign-in folder (PERS-07) ---------------------------------------------------------------

def test_both_services_mount_the_same_sign_in_folder():
    """The default is the container's own folder, so nothing changes until it's set."""
    text = (ROOT / "compose" / "docker-compose.claude-code.yml").read_text(encoding="utf-8")
    mount = "- ${CLAUDE_SIGN_IN_FOLDER:-./data/claude-code/home/.claude}:/data/home/.claude"
    before_sign_in, after = text.split("\n  claude-sign-in:")
    plugin = before_sign_in.split("\n  claude-code:")[1]
    sign_in = after.split("\n  aftercare:")[0]
    assert mount in plugin and mount in sign_in
    assert "CLAUDE_PLUGIN_SIGN_IN_FROM: ${CLAUDE_PLUGIN_SIGN_IN_FROM:-container}" in plugin


def test_init_creates_the_config_folder_before_docker_would(tmp_path):
    """If Docker created a missing mount source itself, on Linux root would own it."""
    import init_secret
    assert init_secret.main(str(tmp_path / "s" / "claude-code.signing"), str(tmp_path / "home")) == 0
    assert (tmp_path / "home" / ".claude").is_dir()
    assert list((tmp_path / "home" / ".claude").iterdir()) == []


# ---- setup/use-computer-sign-in.sh (PERS-07) ------------------------------------------------

SETUP_SH = ROOT / "setup" / "use-computer-sign-in.sh"
COMPOSE_LINE = "COMPOSE_FILE=docker-compose.yml:plugins/claude-code/compose/docker-compose.claude-code.yml"
posix_only = pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"),
                                reason="runs the bash script; needs a POSIX shell")


@pytest.fixture
def compose_dir(tmp_path):
    """A fake core compose folder, a fake home, and a bin folder for fake programs."""
    folder = tmp_path / "compose"
    folder.mkdir()
    (folder / "docker-compose.yml").write_text("services: {}\n")
    (folder / ".env").write_text(f"{COMPOSE_LINE}\nCLAUDE_SIGN_IN_FOLDER=/old/place\nAFTERCARE_SOMETHING=kept\n")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    return {"dir": folder, "home": home, "bin": bin_dir, "log": tmp_path / "docker.log"}


def fake_program(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8", newline="\n")
    path.chmod(0o755)


def run_setup(compose_dir, *args, claude="signed-in", docker_signed_in=True, os_name="Linux",
              uid="1000"):
    def answer(flag):
        return '{"loggedIn": %s, "email": "someone@example.com"}' % ("true" if flag else "false")
    if claude == "signed-in":
        fake_program(compose_dir["bin"] / "claude", f"echo '{answer(True)}'")
    elif claude == "signed-out":
        fake_program(compose_dir["bin"] / "claude", f"echo '{answer(False)}'; exit 1")
    fake_program(compose_dir["bin"] / "docker",
                 f'echo "$*" >> "{compose_dir["log"]}"\n'
                 f'case "$*" in *"auth status"*) echo \'{answer(docker_signed_in)}\' ;; esac')
    env = {"PATH": f"{compose_dir['bin']}:/usr/bin:/bin", "HOME": str(compose_dir["home"]),
           "CLAUDE_SETUP_OS": os_name, "CLAUDE_SETUP_UID": uid}
    return subprocess.run(["bash", str(SETUP_SH), *args], cwd=compose_dir["dir"], env=env,
                          capture_output=True, text=True, input="")


def env_lines(compose_dir):
    return (compose_dir["dir"] / ".env").read_text().splitlines()


def docker_calls(compose_dir):
    log = compose_dir["log"]
    return log.read_text().splitlines() if log.exists() else []


@posix_only
def test_setup_shares_the_folder_and_keeps_every_other_line(compose_dir):
    done = run_setup(compose_dir, "--yes")
    assert done.returncode == 0, done.stdout + done.stderr
    folder = str((compose_dir["home"] / ".claude").resolve())
    assert env_lines(compose_dir) == [COMPOSE_LINE, "AFTERCARE_SOMETHING=kept",
                                      f"CLAUDE_SIGN_IN_FOLDER={folder}",
                                      "CLAUDE_PLUGIN_SIGN_IN_FROM=computer"]
    assert docker_calls(compose_dir)[0] == "compose up -d claude-code"
    assert "App Aftercare now uses the Claude Code sign-in on this computer" in done.stdout
    assert "someone@example.com" not in done.stdout + done.stderr   # only loggedIn is used


@posix_only
def test_setup_asks_first_and_no_means_nothing_changes(compose_dir):
    before = env_lines(compose_dir)
    done = run_setup(compose_dir)                       # stdin is empty: not a yes
    assert done.returncode == 1
    assert "Share it? [y/N]" in done.stdout and "Nothing changed." in done.stdout
    assert env_lines(compose_dir) == before and docker_calls(compose_dir) == []


@posix_only
@pytest.mark.parametrize("kwargs, words", [
    ({"os_name": "Darwin"}, "On a Mac, Claude Code keeps its sign-in in the Keychain"),
    ({"claude": "missing"}, "Claude Code isn't installed on this computer"),
    ({"claude": "signed-out"}, "Claude Code is installed but not signed in"),
    ({"uid": "1001"}, "Your user ID is 1001"),
])
def test_setup_changes_nothing_when_it_cant_share(compose_dir, kwargs, words):
    before = env_lines(compose_dir)
    done = run_setup(compose_dir, "--yes", **kwargs)
    assert done.returncode == 1 and words in done.stdout
    assert env_lines(compose_dir) == before and docker_calls(compose_dir) == []


@posix_only
def test_setup_needs_the_plugin_turned_on(compose_dir):
    (compose_dir["dir"] / ".env").write_text("AFTERCARE_SOMETHING=kept\n")
    done = run_setup(compose_dir, "--yes")
    assert done.returncode == 1 and "isn't turned on yet" in done.stdout


@posix_only
def test_setup_says_so_when_the_container_sees_no_sign_in(compose_dir):
    done = run_setup(compose_dir, "--yes", docker_signed_in=False)
    assert done.returncode == 1 and "doesn't see a sign-in yet" in done.stdout


@posix_only
def test_setup_undo_removes_its_lines_only(compose_dir):
    run_setup(compose_dir, "--yes")
    done = run_setup(compose_dir, "--undo")
    assert done.returncode == 0
    assert env_lines(compose_dir) == [COMPOSE_LINE, "AFTERCARE_SOMETHING=kept"]
    assert docker_calls(compose_dir)[-1] == "compose up -d claude-code"
