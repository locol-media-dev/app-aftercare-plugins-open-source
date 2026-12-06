# SPDX-License-Identifier: Apache-2.0
"""Shared fakes: no Docker, no core, no network. Each test gets its own data folder."""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
FIXTURES = ROOT / "contract" / "fixtures"


class FakeLauncher:
    """Records every container run; `writes` maps a scanner id to files to drop in /work."""

    def __init__(self):
        self.runs = []
        self.ok = True
        self.writes = {}
        self.exit_codes = []
        self.timed_out = False
        self.outputs = []          # PERS-06: what each container prints, in order (a str each)
        self.expect_count = 1000   # what the `expect` file count prints
        self.pull = False

    def available(self):
        return self.ok

    def needs_pull(self, image):
        return self.pull

    def run(self, box, spec, timeout_seconds, on_output=None):
        from launcher.base import Outcome
        self.runs.append({"box": box, "spec": spec, "timeout": timeout_seconds})
        if spec.entrypoint == ["sh"]:  # the framework counting prepared files
            return Outcome(exit_code=0, output=f"{self.expect_count}\n")
        for name, content in self.writes.get(box.scanner_id, {}).items():
            (Path(box.work_dir) / name).write_text(content, encoding="utf-8")
        if box.scanner_id == "git":
            (Path(box.work_dir) / "src").mkdir(exist_ok=True)
        code = self.exit_codes.pop(0) if self.exit_codes else 0
        printed = self.outputs.pop(0) if self.outputs else ""
        if printed and on_output is not None:
            on_output(printed)
        lines = printed.splitlines()
        return Outcome(exit_code=None if self.timed_out else code, timed_out=self.timed_out,
                       log_tail="\n".join(lines[-40:]), log_head="\n".join(lines[:40]),
                       output=printed, seconds=12.0)

    def remove_leftovers(self):
        return 0


class FakeCore:
    """Stands in for core_client: records reports, answers scheduled runs."""

    def __init__(self):
        self.reports = []
        self.progress = []         # PERS-06: running reports that carry a step or output
        self.outputs = {}          # run id -> the output sent with the final report
        self.scheduled = {}
        self.schedules = []

    def report_status(self, run_id, status, message="", step=None, progress=None, output=None):
        if status == "running" and (step is not None or output is not None or progress is not None):
            self.progress.append({"run_id": run_id, "step": step, "progress": progress, "output": output})
            return
        if output is not None:
            self.outputs[run_id] = output
        self.reports.append(("status", run_id, status, message))

    def report_result(self, run_id, summary, findings, truncated, version, message="", output=None):
        if output is not None:
            self.outputs[run_id] = output
        self.reports.append(("result", run_id, {"summary": summary, "findings": findings,
                                                "truncated": truncated, "message": message}))

    def steps(self, run_id):
        return [p["step"] for p in self.progress if p["run_id"] == run_id and p["step"]]

    def scheduled_run(self, user_id, app_id, scanner):
        return self.scheduled.get((user_id, app_id, scanner))

    def all_schedules(self):
        return list(self.schedules)

    def last(self, run_id):
        return [r for r in self.reports if r[1] == run_id][-1]


@pytest.fixture
def env(tmp_path, monkeypatch):
    fixture = json.loads((FIXTURES / "deliveries" / "scanner.catalogue.valid.json").read_text())
    secret = tmp_path / "app-scanner.signing"
    secret.write_text(fixture["signing_secret"])
    token = tmp_path / "app-scanner.token"
    token.write_text("t" * 64)
    root = tmp_path / "roots1"
    (root / "my-app").mkdir(parents=True)
    monkeypatch.setenv("APP_SCANNER_SIGNING_SECRET_FILE", str(secret))
    monkeypatch.setenv("APP_SCANNER_API_TOKEN_FILE", str(token))
    monkeypatch.setenv("APP_SCANNER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("APP_SCANNER_SCANNERS_DIR", str(REPO))
    monkeypatch.setenv("APP_SCANNER_ROOT_1", "/home/you/code")
    monkeypatch.setenv("APP_SCANNER_ROOT_1_MOUNT", str(root))
    for slot in (2, 3):
        monkeypatch.delenv(f"APP_SCANNER_ROOT_{slot}", raising=False)
    for name in ("APP_SCANNER_DENY_HOST_PORTS", "APP_SCANNER_PLUGINS", "APP_SCANNER_QUEUE_LIMIT",
                 "APP_SCANNER_CONCURRENCY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TZ", "UTC")

    import core_client
    import verify
    import worker
    import scheduler
    import app as app_module
    fake_core = FakeCore()
    for name in ("report_status", "report_result", "scheduled_run", "all_schedules"):
        monkeypatch.setattr(core_client, name, getattr(fake_core, name))
    monkeypatch.setattr(verify.time, "time", lambda: fixture["verify_at"])
    monkeypatch.setattr(worker, "_is_up", lambda url: True)
    launcher = FakeLauncher()
    app_module.setup(launcher=launcher)
    return type("Env", (), {"tmp": tmp_path, "core": fake_core, "launcher": launcher, "root": root,
                            "app": app_module, "fixture": fixture})


def signed(env, event, data, delivery_id="00000000-0000-4000-8000-00000000abcd"):
    """A delivery signed like core signs one, at the fixtures' moment."""
    from verify import signature_for
    body = json.dumps({"event": event, "version": 1, "delivery_id": delivery_id,
                       "occurred_at": "2026-10-10T00:00:00+00:00", "data": data}).encode()
    timestamp = env.fixture["verify_at"]
    headers = {"Content-Type": "application/json", "X-Aftercare-Event": event, "X-Aftercare-Delivery": delivery_id,
               "X-Aftercare-Timestamp": str(timestamp), "X-Aftercare-Contract-Version": "2.0.0",
               "X-Aftercare-Signature": signature_for(env.fixture["signing_secret"].encode(), timestamp, body)}
    return body, headers
