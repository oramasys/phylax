"""Guard: the legacy name must not return to tracked code or config files.

Every file git tracks is checked, by name and by content. Markdown is documentation
prose (history), so it is left out. This file is the only other one skipped.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
OWN = Path(__file__).resolve().relative_to(ROOT).as_posix()
WORD = "ultrathink"


def _tracked() -> list[str]:
    """Every tracked path, repository-relative with forward slashes."""
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout
    return [os.fsdecode(name) for name in out.split(b"\0") if name]


def _content(path: Path) -> bytes:
    """Raw bytes of a tracked entry; a symlink yields its target and is never followed."""
    if path.is_symlink():
        return os.fsencode(os.readlink(path))
    # A submodule, or a file removed from the working tree, has no bytes to read.
    return path.read_bytes() if path.is_file() else b""


def test_legacy_name_is_absent_from_code_and_config() -> None:
    tracked = _tracked()
    assert tracked, "git ls-files returned nothing, so nothing was checked"
    hits: list[str] = []
    for name in tracked:
        if name == OWN or name.lower().endswith(".md"):
            continue
        if WORD in name.lower():
            hits.append(name)
        lines = _content(ROOT / name).split(b"\n")
        hits += [
            f"{name}:{number}"
            for number, line in enumerate(lines, 1)
            if WORD.encode() in line.lower()
        ]
    if hits:
        pytest.fail("legacy name found in:\n" + "\n".join(hits), pytrace=False)
