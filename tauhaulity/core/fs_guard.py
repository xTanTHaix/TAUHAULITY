"""Symlink-safe, root-contained filesystem traversal helpers."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Final

DEFAULT_SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "target",
    }
)


def safe_resolve_dir(root: Path) -> Path | None:
    """Strictly resolve ``root`` as an existing non-broken directory, or return None."""
    try:
        root_resolved = Path(root).resolve(strict=True)
    except OSError:
        return None
    try:
        if not root_resolved.is_dir():
            return None
    except OSError:
        return None
    return root_resolved


def is_safe_contained(
    candidate: Path,
    root_resolved: Path,
    *,
    strict: bool = True,
) -> Path | None:
    """Return resolved ``candidate`` if it is not a symlink/junction and stays inside ``root_resolved``."""
    try:
        if candidate.is_symlink() or candidate.is_junction():
            return None
        resolved = candidate.resolve(strict=strict)
    except OSError:
        return None
    if not resolved.is_relative_to(root_resolved):
        return None
    return resolved


def safe_walk_entries(
    root: Path,
    *,
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS,
    max_depth: int | None = None,
    dir_predicate: Callable[[Path, str], bool] | None = None,
    file_filter: Callable[[str], bool] | None = None,
) -> Iterator[tuple[Path, int, list[Path]]]:
    """Yield ``(dir_resolved, depth, safe_files)`` with symlink and containment checks.

    Uses ``os.scandir`` for fast non-following traversal while pruning symlinks,
    junctions, ``skip_dirs``, escapes outside ``root``, and ``dir_predicate``
    rejections. When ``file_filter`` is provided, filename filtering runs before
    per-file symlink/resolve syscalls.
    """
    root_resolved = safe_resolve_dir(root)
    if root_resolved is None:
        return
    skip_lower = frozenset(name.lower() for name in skip_dirs)

    def _walk(base: Path, depth: int) -> Iterator[tuple[Path, int, list[Path]]]:
        try:
            with os.scandir(base) as entries:
                entry_list = list(entries)
        except OSError:
            return

        dir_entries: list[tuple[str, Path]] = []
        safe_files: list[Path] = []
        can_descend = max_depth is None or depth < max_depth

        entry_list.sort(key=lambda item: item.name)
        for entry in entry_list:
            name = entry.name
            try:
                if entry.is_symlink():
                    continue
                is_dir_nofollow = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue

            if is_dir_nofollow:
                if not can_descend:
                    continue
                if name in skip_dirs or name.lower() in skip_lower:
                    continue
                sub_resolved = is_safe_contained(Path(entry.path), root_resolved, strict=True)
                if sub_resolved is None:
                    continue
                if dir_predicate is not None and not dir_predicate(sub_resolved, name):
                    continue
                dir_entries.append((name, sub_resolved))
                continue

            if file_filter is not None and not file_filter(name):
                continue

            try:
                if os.path.isjunction(entry.path):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                file_resolved = Path(entry.path).resolve(strict=True)
            except OSError:
                continue
            if not file_resolved.is_relative_to(root_resolved):
                continue
            safe_files.append(file_resolved)

        yield base, depth, safe_files
        for _name, sub_dir in dir_entries:
            yield from _walk(sub_dir, depth + 1)

    yield from _walk(root_resolved, 0)


def safe_walk_files(
    root: Path,
    *,
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS,
    max_files: int | None = None,
) -> Iterator[Path]:
    """Yield regular non-symlink files contained under ``root`` within optional ``max_files``."""
    if max_files is not None and max_files <= 0:
        return
    root_resolved = safe_resolve_dir(root)
    if root_resolved is None:
        return
    skip_lower = frozenset(name.lower() for name in skip_dirs)
    yielded = 0

    for current, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        base = Path(current)
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            if name in skip_dirs or name.lower() in skip_lower:
                continue
            dir_candidate = base / name
            if is_safe_contained(dir_candidate, root_resolved, strict=True) is None:
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if max_files is not None and yielded >= max_files:
                return
            candidate = base / filename
            try:
                if candidate.is_symlink() or candidate.is_junction():
                    continue
                resolved = candidate.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root_resolved):
                continue
            try:
                if not resolved.is_file():
                    continue
            except OSError:
                continue
            yielded += 1
            yield resolved
