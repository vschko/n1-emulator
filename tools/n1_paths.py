# Copyright (c) 2026 Vladislav Shevchenko

"""Filesystem conventions for the isolated N1 host and radio tools."""

from contextlib import contextmanager
import os
from pathlib import Path
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def log_file(name):
    directory = Path(os.environ.get("N1_LOG_DIR") or ROOT / "build")
    directory.mkdir(parents=True, exist_ok=True)
    return str(directory / name)


@contextmanager
def socket_directory(prefix="n1-"):
    """Allocate private sockets and reserve space for the longest socket name."""
    # Use a short private directory when a deeply nested TMPDIR would
    # exceed Darwin's 104-byte sun_path or break QEMU option parsing.
    override = os.environ.get("N1_SOCKET_DIR")
    roots = [override] if override else [tempfile.gettempdir(), ROOT / "build", Path.home()]
    for root in roots:
        directory = Path(root).absolute()
        if not directory.is_dir() or "," in str(directory):
            continue
        with tempfile.TemporaryDirectory(prefix=prefix, dir=str(directory)) as tmp:
            if len(os.fsencode(os.path.join(tmp, "radio"))) < 104:
                yield tmp
                return
    raise ValueError("choose a short existing N1_SOCKET_DIR without commas")
