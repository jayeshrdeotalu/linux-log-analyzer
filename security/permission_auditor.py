"""File ownership and permission security audit."""

from __future__ import annotations

import os
import pwd
import stat
from pathlib import Path


EXCLUDED_PARTS = {"/proc", "/sys", "/dev"}


class PermissionAuditor:
    def __init__(self, root: Path, expected_owner: str | None = None) -> None:
        self.root = root.resolve()
        self.expected_owner = expected_owner

    def _owner_name(self, uid: int) -> str:
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    @staticmethod
    def _group_name(gid: int) -> str:
        try:
            import grp
            return grp.getgrgid(gid).gr_name
        except (KeyError, ImportError):
            return str(gid)

    def _is_excluded(self, path: Path) -> bool:
        resolved = str(path.resolve(strict=False))
        return any(resolved == item or resolved.startswith(item + "/") for item in EXCLUDED_PARTS)

    def audit(self) -> dict:
        findings = []
        errors = []
        if self._is_excluded(self.root):
            return {"findings": [], "errors": ["Virtual filesystem scan is excluded"], "scanned": 0}
        if not self.root.exists():
            return {"findings": [], "errors": [f"Directory not found: {self.root}"], "scanned": 0}

        scanned = 0
        try:
            entries = os.walk(self.root, onerror=lambda exc: errors.append(str(exc)))
            for directory, dirnames, filenames in entries:
                dirnames[:] = [name for name in dirnames if not self._is_excluded(Path(directory) / name)]
                for name in dirnames + filenames:
                    path = Path(directory) / name
                    try:
                        info = path.stat(follow_symlinks=False)
                    except (PermissionError, FileNotFoundError, OSError) as exc:
                        errors.append(f"{path}: {exc}")
                        continue
                    scanned += 1
                    mode = stat.S_IMODE(info.st_mode)
                    issues = []
                    is_directory = stat.S_ISDIR(info.st_mode)
                    sticky_directory = is_directory and mode & stat.S_ISVTX
                    if mode & stat.S_IWOTH and not sticky_directory:
                        issues.append("World-writable")
                    if is_directory and mode & stat.S_IWOTH and not sticky_directory:
                        issues.append("World-writable directory without sticky bit")
                    if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
                        if mode & (stat.S_IWGRP | stat.S_IWOTH):
                            issues.append("Executable file is writable by group or others")
                    owner = self._owner_name(info.st_uid)
                    if self.expected_owner and owner != self.expected_owner:
                        issues.append("Unexpected ownership")

                    if issues:
                        findings.append({
                            "path": str(path),
                            "owner": self._owner_name(info.st_uid),
                            "group": self._group_name(info.st_gid),
                            "permission_bits": stat.filemode(info.st_mode),
                            "octal": oct(mode),
                            "issues": "; ".join(issues),
                            "severity": (
                                "CRITICAL"
                                if any(
                                    issue.startswith("World-writable")
                                    for issue in issues
                                )
                                else "WARNING"
                            ),
                        })
        except (PermissionError, OSError) as exc:
            errors.append(str(exc))
        return {"findings": findings, "errors": errors, "scanned": scanned}
