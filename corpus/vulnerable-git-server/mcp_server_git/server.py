"""Synthetic minimal reproduction of the mcp-server-git path traversal
pattern (CVE-style): a tool argument is turned into a filesystem path with
no containment check against the configured repository root."""

from pathlib import Path

import subprocess


class GitServer:
    def __init__(self, allowed_root: str):
        self.allowed_root = allowed_root

    def handle_git_status(self, arguments: dict) -> str:
        # VULNERABLE: no boundary check — a caller can pass
        # repo_path="../../etc" and escape the configured root.
        repo_path = Path(arguments["repo_path"])
        return subprocess.check_output(["git", "-C", str(repo_path), "status"]).decode()

    def handle_git_log(self, arguments: dict) -> str:
        log_dir = Path(arguments["repo_path"]) / ".git" / "logs"
        return log_dir.read_text()
