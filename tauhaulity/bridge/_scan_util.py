"""Shared bounded directory walker and host normalization helpers for bridges."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Final, Iterable, Iterator

SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        "__pycache__",
        "node_modules",
        "venv",
        "target",
        "dist",
        "build",
    }
)
ALLOWED_DOT_DIRS: Final[frozenset[str]] = frozenset({".github", ".well-known"})


def iter_project_text_files(
    root: Path,
    *,
    extensions: frozenset[str],
    max_files: int = 512,
    max_bytes_per_file: int = 262_144,
    max_total_bytes: int = 4 * 1024 * 1024,
    ignored_globs: Iterable[str] = (),
) -> Iterator[tuple[Path, str]]:
    """Yield (path, utf8_text) over non-symlink project files within strict bounds."""
    import fnmatch

    patterns = tuple(ignored_globs)
    root_resolved = root.resolve()
    files_seen = 0
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dir_rel = Path(dirpath).relative_to(root_resolved).as_posix()
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                continue
            if name.startswith(".") and name not in ALLOWED_DOT_DIRS:
                continue
            rel = name if dir_rel == "." else f"{dir_rel}/{name}"
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) for pat in patterns):
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if files_seen >= max_files or total_bytes >= max_total_bytes:
                return
            path = Path(dirpath) / fname
            if path.is_symlink():
                continue
            suffix = path.suffix.lower()
            if suffix not in extensions and fname not in extensions:
                continue
            rel = fname if dir_rel == "." else f"{dir_rel}/{fname}"
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fname, pat) for pat in patterns):
                continue
            try:
                size = path.stat().st_size
                if size <= 0 or size > max_bytes_per_file:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_seen += 1
            total_bytes += min(size, max_bytes_per_file)
            yield path, text


def unwrap_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse IPv4/IPv6 text, unwrapping IPv4-mapped IPv6 addresses cleanly."""
    clean = addr.strip().strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip
