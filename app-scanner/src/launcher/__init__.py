# SPDX-License-Identifier: Apache-2.0
"""Launchers start one container per scan. Docker (Compose) now; k8s Jobs later (cloud)."""

from launcher.base import Box, Launcher, Outcome  # noqa: F401
