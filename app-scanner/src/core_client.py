# SPDX-License-Identifier: Apache-2.0
"""Calls back to core's plugin service API (contract 1.4, progress and output from 1.5),
with this plugin's token.

Short timeouts, no retries beyond one for a dropped connection: a report that can't
be delivered leaves the run for core to mark "No word from the scanner" after two
hours, which is the honest outcome.
"""

from typing import Optional

import httpx

import settings

TIMEOUT = httpx.Timeout(10.0, connect=5.0)
PREFIX = "/api/plugin/v1"


class CoreError(Exception):
    def __init__(self, status: Optional[int], detail: str = ""):
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail


def _request(method: str, path: str, json_body=None, params=None) -> dict:
    headers = {"Authorization": f"Bearer {settings.api_token()}"}
    url = settings.core_url() + PREFIX + path
    for attempt in (1, 2):
        try:
            response = httpx.request(method, url, json=json_body, params=params, headers=headers,
                                     timeout=TIMEOUT, follow_redirects=False, trust_env=False)
        except httpx.TransportError:
            if attempt == 2:
                raise CoreError(None, "unreachable")
            continue
        if response.status_code >= 400:
            try:
                detail = str(response.json().get("detail", ""))
            except ValueError:
                detail = ""
            raise CoreError(response.status_code, detail)
        return response.json()
    raise CoreError(None, "unreachable")


def report_status(run_id: str, status: str, message: str = "", step: Optional[str] = None,
                  progress: Optional[int] = None, output: Optional[str] = None) -> None:
    """Contract 1.5 (CORE-62) adds step, progress and output; each is sent only when given,
    so a plain call is exactly what contract 1.4 expects."""
    body = {"status": status, "message": message[:1000]}
    if step:
        body["step"] = step[:120]
    if progress is not None:
        body["progress"] = max(0, min(100, int(progress)))
    if output is not None:
        body["output"] = output
    _request("PUT", f"/scans/{run_id}/status", body)


def report_result(run_id: str, summary: dict, findings: list, truncated: bool, version: str,
                  message: str = "", output: Optional[str] = None) -> None:
    body = {"summary": summary, "findings": findings, "truncated": truncated,
            "scanner_version": version[:100], "message": message[:1000]}
    if output is not None:
        body["output"] = output
    _request("PUT", f"/scans/{run_id}/result", body)


def scheduled_run(user_id: str, app_id: str, scanner: str) -> Optional[dict]:
    """{run_id, target, options} for a due schedule, or None when core says not_scheduled."""
    try:
        return _request("POST", f"/users/{user_id}/apps/{app_id}/scanners/{scanner}/scans",
                        {"trigger": "schedule"})
    except CoreError as e:
        if e.status == 404:
            return None
        raise


def all_schedules() -> list:
    """Every schedule core has for this plugin's scanners, all pages."""
    out, cursor = [], None
    while True:
        params = {"limit": 500}
        if cursor:
            params["cursor"] = cursor
        page = _request("GET", "/app-scanner/schedules", params=params)
        out.extend(page.get("schedules") or [])
        cursor = page.get("next_cursor")
        if not cursor:
            return out
