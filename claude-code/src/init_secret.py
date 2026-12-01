# SPDX-License-Identifier: Apache-2.0
"""One-time setup before either side starts (the Compose override's plugin-init service).

    python src/init_secret.py /plugins-secrets/claude-code.signing [/data/home]

- Creates the signing secret core and this plugin share, if it doesn't exist yet. It
  never overwrites one: replacing it would need both sides restarted.
- Creates Claude Code's home folder, if given, so `claude auth login` (claude-sign-in)
  has somewhere to keep its sign-in. Only the folders: what goes in them is the CLI's.
  That includes home/.claude, because the Compose override mounts a folder there. When
  it's the default (this one), creating it here first means it's ours (uid 1000). If
  Docker had to create a missing mount source itself, on Linux it would belong to root
  and Claude Code couldn't write its sign-in.
"""

import os
import secrets
import sys


def main(path: str, home=None) -> int:
    if home:
        os.makedirs(os.path.join(home, ".claude"), exist_ok=True)
    if os.path.exists(path) and os.path.getsize(path) >= 32:
        print(f"[claude-code] signing secret present: {path}")
        return 0
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(32) + "\n")
    os.chmod(path, 0o640)  # core's container reads it as the same uid; group-read is harmless
    print(f"[claude-code] signing secret created: {path}")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(main(args[0] if args else "/plugins-secrets/claude-code.signing",
                  args[1] if len(args) > 1 else None))
