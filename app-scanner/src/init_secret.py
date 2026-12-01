# SPDX-License-Identifier: Apache-2.0
"""One-time setup before either side starts (the Compose override's plugin-init service).

    python src/init_secret.py /plugins-secrets app-scanner /data

- Creates the signing secret (core signs calls with it) and the API token (this plugin
  calls core with it), if they don't exist yet. Never overwrites one: replacing it would
  need both sides restarted.
- Creates the data folder's work/ and an empty no-root/ (the default for unset
  APP_SCANNER_ROOT_* mounts, so Compose always has something to mount).
"""

import os
import secrets
import sys


def _secret(path: str) -> None:
    if os.path.exists(path) and os.path.getsize(path) >= 32:
        print(f"[app-scanner] present: {path}")
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(32) + "\n")
    os.chmod(path, 0o640)  # core's container reads it as the same uid
    print(f"[app-scanner] created: {path}")


def main(secrets_dir: str, name: str, data_dir: str) -> int:
    _secret(os.path.join(secrets_dir, f"{name}.signing"))
    _secret(os.path.join(secrets_dir, f"{name}.token"))
    for sub in ("work", "no-root"):
        os.makedirs(os.path.join(data_dir, sub), exist_ok=True)
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(main(args[0] if args else "/plugins-secrets", args[1] if len(args) > 1 else "app-scanner",
                  args[2] if len(args) > 2 else "/data"))
