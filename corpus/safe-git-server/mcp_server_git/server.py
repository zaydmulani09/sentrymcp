"""Patched version of the git-server example: the resolved path is checked
for containment against the configured repository root before use."""

from pathlib import Path

import subprocess


class GitServer:
    def __init__(self, allowed_root: str):
        self.allowed_root = Path(allowed_root).resolve()

    def _resolve_safe(self, raw_path: str) -> Path:
        candidate = (self.allowed_root / raw_path).resolve()
        if not candidate.is_relative_to(self.allowed_root):
            raise ValueError("path escapes allowed root")
        return candidate

    def handle_git_status(self, arguments: dict) -> str:
        repo_path = self._resolve_safe(arguments["repo_path"])
        return subprocess.check_output(["git", "-C", str(repo_path), "status"]).decode()

    def handle_git_log(self, arguments: dict) -> str:
        log_dir = self._resolve_safe(arguments["repo_path"]) / ".git" / "logs"
        return log_dir.read_text()
