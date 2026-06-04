"""Shared helpers for adapters that shell out to external binaries."""

from __future__ import annotations

import asyncio
import logging
import tempfile
from pathlib import Path
from typing import List, Sequence, Tuple

logger = logging.getLogger(__name__)


async def run_subprocess(
    args: Sequence[str],
    *,
    stdin: str = "",
    cwd: str | None = None,
) -> Tuple[int, str, str]:
    """Run a subprocess and capture stdout/stderr.

    Returns ``(returncode, stdout, stderr)``. Never raises — errors surface
    as a non-zero exit code and/or stderr text.
    """
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if stdin else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd,
    )
    out_b, err_b = await proc.communicate(input=stdin.encode() if stdin else None)
    return proc.returncode or 0, out_b.decode(errors="replace"), err_b.decode(errors="replace")


def write_wordlist(candidates: Sequence[str]) -> Path:
    """Write candidates to a tempfile and return its path (caller owns cleanup)."""
    tf = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt", encoding="utf-8")
    for c in candidates:
        tf.write(f"{c}\n")
    tf.flush()
    tf.close()
    return Path(tf.name)
