"""Adapter for sa7mon/S3Scanner (https://github.com/sa7mon/S3Scanner).

Targets the ``pip install s3scanner`` Python distribution. Invocation:

    s3scanner scan --buckets-file <path>

Output is one line per bucket in the form:

    <bucket> | bucket_not_exist
    <bucket> | bucket_exists | AuthUsers: [<perms>], AllUsers: [<perms>]

AllUsers holding ``Read`` / ``FullControl`` / ``ReadACP`` => publicly exposed.
Otherwise the bucket exists but is access-restricted (FORBIDDEN).

If the binary isn't installed, the adapter returns an empty run with
``binary_available=False``.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
from typing import List, Optional

from .base import BaselineAdapter, BaselineFinding, ToolStatus
from ._shell import run_subprocess, write_wordlist

logger = logging.getLogger(__name__)

_EXIST_RE = re.compile(
    r"^(?P<bucket>[A-Za-z0-9.\-]+)\s*\|\s*bucket_exists"
    r"(?:\s*\|\s*AuthUsers:\s*\[(?P<auth>[^\]]*)\])?"
    r"(?:\s*,\s*AllUsers:\s*\[(?P<all>[^\]]*)\])?",
)
_NOT_EXIST_RE = re.compile(r"^(?P<bucket>[A-Za-z0-9.\-]+)\s*\|\s*bucket_not_exist")

_PUBLIC_PERMS = {"READ", "FULLCONTROL", "READACP", "FULL_CONTROL"}


def _resolve_binary() -> Optional[str]:
    """Find s3scanner.exe on PATH or in the active Python's Scripts dir."""
    found = shutil.which("s3scanner")
    if found:
        return found
    # Fall back to <sys.prefix>/Scripts — pip installs CLI entrypoints there
    # and on Windows that dir isn't always on PATH for subprocesses.
    import sys
    scripts_dir = os.path.join(getattr(sys, "prefix", ""), "Scripts")
    candidate = os.path.join(scripts_dir, "s3scanner.exe")
    if os.path.isfile(candidate):
        return candidate
    candidate = os.path.join(scripts_dir, "s3scanner")
    if os.path.isfile(candidate):
        return candidate
    return None


class S3ScannerAdapter(BaselineAdapter):
    tool_name = "s3scanner"
    binary_name = "s3scanner"
    default_timeout_seconds = 900.0

    def is_available(self) -> bool:
        return _resolve_binary() is not None

    async def _run(self, target: str, candidates: List[str]) -> List[BaselineFinding]:
        binary = _resolve_binary()
        if binary is None:
            return []
        wordlist = write_wordlist(candidates)
        args = [binary, "scan", "--buckets-file", str(wordlist)]
        try:
            rc, stdout, stderr = await run_subprocess(args)
            if rc != 0 and not stdout:
                logger.warning("s3scanner exited %s: %s", rc, stderr[:400])
        finally:
            try:
                os.unlink(wordlist)
            except OSError:
                pass

        return self._parse_text(stdout)

    def _parse_text(self, stdout: str) -> List[BaselineFinding]:
        findings: List[BaselineFinding] = []
        seen: set = set()
        for line in stdout.splitlines():
            line = line.strip()
            if not line or line.startswith("Bucket scan raised exception"):
                continue
            m = _EXIST_RE.match(line)
            if m:
                name = m.group("bucket").lower()
                if name in seen:
                    continue
                seen.add(name)
                all_perms_raw = (m.group("all") or "").strip()
                all_perms = {p.strip().upper().replace(" ", "") for p in all_perms_raw.split(",") if p.strip()}
                if all_perms & _PUBLIC_PERMS:
                    status = ToolStatus.EXPOSED
                else:
                    status = ToolStatus.FORBIDDEN
                findings.append(BaselineFinding(
                    bucket_name=name, status=status, found_by=self.tool_name,
                    extra={
                        "all_users_perms": sorted(all_perms),
                        "auth_users_perms_raw": (m.group("auth") or "").strip(),
                    },
                ))
                continue
            m2 = _NOT_EXIST_RE.match(line)
            if m2:
                name = m2.group("bucket").lower()
                if name in seen:
                    continue
                seen.add(name)
                findings.append(BaselineFinding(
                    bucket_name=name, status=ToolStatus.NOT_FOUND, found_by=self.tool_name,
                ))
        return findings
