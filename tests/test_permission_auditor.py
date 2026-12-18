from pathlib import Path

from security.permission_auditor import PermissionAuditor


def test_permission_audit_finds_world_writable(tmp_path):
    unsafe = tmp_path / "unsafe.txt"
    unsafe.write_text("test", encoding="utf-8")
    unsafe.chmod(0o777)

    result = PermissionAuditor(Path(tmp_path)).audit()

    assert any("World-writable" in finding["issues"] for finding in result["findings"])


def test_group_writable_directory_is_not_automatically_unsafe(tmp_path):
    directory = tmp_path / "shared"
    directory.mkdir()
    directory.chmod(0o775)

    result = PermissionAuditor(tmp_path).audit()

    assert not any(finding["path"] == str(directory) for finding in result["findings"])


def test_sticky_world_writable_directory_is_not_flagged(tmp_path):
    directory = tmp_path / "shared-tmp"
    directory.mkdir()
    directory.chmod(0o1777)

    result = PermissionAuditor(tmp_path).audit()

    assert not any(finding["path"] == str(directory) for finding in result["findings"])
