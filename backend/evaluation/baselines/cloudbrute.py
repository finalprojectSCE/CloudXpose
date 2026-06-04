"""Adapter for 0xsha/CloudBrute (https://github.com/0xsha/CloudBrute).

Invocation contract (v1.0.7):
    cloudbrute -d <placeholder> -k <prefix> -w <suffixes> -c amazon \\
               -m storage -o <outfile>

CloudBrute writes findings to ``<outfile>`` (and logs them to stderr) in the
form:
    403: Protected - <bucket>.s3.amazonaws.com
    200: Open - <bucket>.s3.amazonaws.com

Notes
~~~~~
* ``-c amazon`` skips the broken target-connectivity check that otherwise
  aborts the run on synthetic / unresolvable domains with "Can't Connect to
  host".
* CloudBrute's permutation engine combines ``keyword`` × ``wordlist`` entries.
  Feeding it raw bucket names as the wordlist with no keyword yields
  candidates like ``-bucket`` that AWS rejects as invalid hostnames. Instead
  we derive the longest common prefix of the candidates and use it as the
  keyword, then strip it off each candidate to get the suffix wordlist.
* CloudBrute writes its findings to a file via ``-o``. We use a per-target
  tempfile so concurrent target runs don't stomp on each other.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from .base import BaselineAdapter, BaselineFinding, ToolStatus
from ._shell import run_subprocess, write_wordlist

logger = logging.getLogger(__name__)

# CloudBrute v1.0.7 emits result lines like:
#   403: Protected - bucket.s3.amazonaws.com
#   200: Open - bucket.s3.amazonaws.com
# Older versions emitted:
#   [+] https://bucket.s3.amazonaws.com (200)
#   [FOUND] https://bucket.s3.us-east-1.amazonaws.com 200
# Accept any of those.
_RESULT_RE_NEW = re.compile(
    # Match anywhere in the line — stderr-emitted lines are prefixed by a
    # ``9:13PM WRN`` log header, but the on-disk ``-o`` file is clean.
    r"(?:^|\s)(?P<code>\d{3}):\s*\S+\s*-\s*"
    r"(?P<bucket>[a-z0-9.\-]+)"
    r"\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com",
    re.IGNORECASE,
)
_RESULT_RE_OLD = re.compile(
    r"\[(?:\+|FOUND|OK|EXPOSED)\]\s+"
    r"https?://(?P<bucket>[a-z0-9.\-]+)"
    r"\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com"
    r"(?:\s*\(?(?P<code>\d{3})\)?)?",
    re.IGNORECASE,
)

_CB_ENV = "CLOUDBRUTE_DIR"
_CB_DEFAULTS = [
    os.path.expanduser(r"~\bin\cloudbrute_unpack"),
    os.path.expanduser(r"~\bin"),
    os.path.expanduser(r"~/bin"),
    r"C:\Users\blof2\bin\cloudbrute_unpack",
    r"C:\Users\blof2\bin",
    r"C:\tools\cloudbrute",
    r"/usr/local/share/cloudbrute",
]

# CloudBrute v1.0.7 retries forever on per-request timeouts ("4/3 133.33%"
# loops). Cap the wall-clock here so a single target can't hang the suite.
_PER_TARGET_TIMEOUT_S = 90.0


def _has_install_assets(p: Path) -> bool:
    """CloudBrute needs its ``config/`` + ``data/`` dirs beside the binary."""
    binary = (p / "cloudbrute.exe").is_file() or (p / "cloudbrute").is_file()
    assets = (p / "config").is_dir() and (p / "data").is_dir()
    return binary and assets


def _resolve_install() -> Optional[Path]:
    env = os.environ.get(_CB_ENV)
    candidates = [env] if env else []
    candidates.extend(_CB_DEFAULTS)
    which = shutil.which("cloudbrute") or shutil.which("cloudbrute.exe")
    if which:
        candidates.append(str(Path(which).parent))
    for c in candidates:
        if not c:
            continue
        p = Path(c)
        if _has_install_assets(p):
            return p
    return None


def _longest_common_prefix(items: List[str]) -> str:
    if not items:
        return ""
    s_min = min(items)
    s_max = max(items)
    for i, ch in enumerate(s_min):
        if ch != s_max[i]:
            return s_min[:i]
    return s_min


def _split_keyword_and_suffixes(candidates: List[str]) -> Tuple[str, List[str]]:
    """Derive a CloudBrute-friendly keyword + wordlist from candidate names.

    Strategy: longest common prefix → keyword (trimmed at the last ``-`` or
    ``.`` so we don't split mid-token); each candidate's remainder after
    ``<keyword>-`` becomes a wordlist entry.

    Falls back to (first_candidate, ["a"]) when no useful prefix exists, so
    cloudbrute still has *something* meaningful to combine.
    """
    cleaned = [c.strip().lower() for c in candidates if c and c.strip()]
    if not cleaned:
        return "", []
    prefix = _longest_common_prefix(cleaned)
    # Trim the prefix back to the last delimiter so we don't truncate inside
    # an org token (e.g. ``acme-corp-45a`` → ``acme-corp-45ae`` → trim to
    # ``acme-corp-45ae`` is fine but ``acme-corp-`` is preferable to
    # ``acme-corp-4`` if only one bucket exists).
    for delim in ("-", "."):
        idx = prefix.rfind(delim)
        if idx > 0 and idx >= len(prefix) - 8:
            prefix = prefix[:idx]
            break
    if not prefix:
        # No shared structure → fall back to the first candidate as keyword
        # and the rest as the wordlist. CloudBrute will still test the
        # keyword × wordlist permutations.
        return cleaned[0], cleaned[1:] or ["a"]

    suffixes: List[str] = []
    seen: set = set()
    for c in cleaned:
        if c == prefix:
            continue
        if c.startswith(prefix + "-"):
            tail = c[len(prefix) + 1:]
        elif c.startswith(prefix + "."):
            tail = c[len(prefix) + 1:]
        elif c.startswith(prefix):
            tail = c[len(prefix):]
        else:
            continue
        if tail and tail not in seen:
            seen.add(tail)
            suffixes.append(tail)
    if not suffixes:
        suffixes = ["a"]
    return prefix, suffixes


class CloudBruteAdapter(BaselineAdapter):
    tool_name = "cloudbrute"
    binary_name = "cloudbrute"
    default_timeout_seconds = 900.0

    def is_available(self) -> bool:
        return _resolve_install() is not None

    async def _run(self, target: str, candidates: List[str]) -> List[BaselineFinding]:
        install = _resolve_install()
        if install is None:
            logger.warning(
                "cloudbrute install dir (with config/+data/) not found; "
                "set CLOUDBRUTE_DIR or place the unpacked release at one of: %s",
                ", ".join(_CB_DEFAULTS),
            )
            return []
        binary = str(install / ("cloudbrute.exe" if os.name == "nt" else "cloudbrute"))
        cwd = str(install)

        keyword, suffixes = _split_keyword_and_suffixes(candidates)
        if not keyword:
            logger.info("cloudbrute: no usable candidates for target=%s", target)
            return []

        wordlist_path = write_wordlist(suffixes)
        # Per-target output file so parallel runs don't overwrite each other.
        outfile = tempfile.NamedTemporaryFile(
            mode="w", delete=False, suffix=".cloudbrute.txt", encoding="utf-8"
        )
        outfile.close()
        outpath = outfile.name

        # ``-c amazon`` forces the AWS provider and skips the broken
        # target-connectivity check (which otherwise aborts on unresolvable
        # synthetic ``.eval`` domains). The placeholder ``-d`` is required by
        # the CLI but is not used for the actual scan surface.
        # ``-T 30`` per-request timeout: with anything tighter (eg -T 8) most
        # S3 probes time out before the TLS handshake completes and cloudbrute
        # silently drops the candidate, producing only a fraction of real
        # findings. ``-t 5`` keeps thread count modest so AWS doesn't
        # 503-throttle bursts of parallel probes.
        args = [
            binary,
            "-d", "example.com",
            "-k", keyword,
            "-w", str(wordlist_path),
            "-m", "storage",
            "-c", "amazon",
            "-o", outpath,
            "-t", "5",
            "-T", "30",
        ]
        rc, stdout, stderr = -1, "", ""
        try:
            try:
                rc, stdout, stderr = await self._run_with_timeout(args, cwd, _PER_TARGET_TIMEOUT_S)
            except TimeoutError:
                logger.warning(
                    "cloudbrute target %s exceeded %.0fs — partial results from %s",
                    target, _PER_TARGET_TIMEOUT_S, outpath,
                )
            findings = self._read_findings(outpath, stdout, stderr, target, rc, cwd)
        finally:
            for p in (wordlist_path, Path(outpath)):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        return findings

    async def _run_with_timeout(self, args, cwd, timeout):
        import asyncio
        return await asyncio.wait_for(run_subprocess(args, cwd=cwd), timeout=timeout)

    def _read_findings(
        self, outpath: str, stdout: str, stderr: str, target: str, rc: int, cwd: str
    ) -> List[BaselineFinding]:
        text = ""
        try:
            with open(outpath, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            pass
        # Stderr is the secondary source (cloudbrute logs each hit there too).
        # Concatenate so the parser sees both — dedupe is handled inside.
        combined = "\n".join(p for p in (text, stdout, stderr) if p)
        findings = self._parse_output(combined)
        if not findings:
            logger.warning(
                "cloudbrute produced no findings for %s (rc=%s, cwd=%s): "
                "stderr_tail=%s",
                target, rc, cwd, stderr[-400:].strip() or "<empty>",
            )
        return findings

    def _parse_output(self, blob: str) -> List[BaselineFinding]:
        findings: List[BaselineFinding] = []
        seen: set = set()
        # Strip ANSI colour codes so the regex anchors match.
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        for raw in blob.splitlines():
            line = ansi.sub("", raw).strip()
            if not line:
                continue
            m = _RESULT_RE_NEW.search(line) or _RESULT_RE_OLD.search(line)
            if not m:
                continue
            bucket = m.group("bucket").lower()
            if bucket in seen:
                continue
            seen.add(bucket)
            code_str = m.groupdict().get("code")
            http = int(code_str) if code_str and code_str.isdigit() else None
            if http == 200:
                status = ToolStatus.EXPOSED
            elif http == 403:
                status = ToolStatus.FORBIDDEN
            elif http == 404:
                status = ToolStatus.NOT_FOUND
            else:
                status = ToolStatus.UNKNOWN
            findings.append(BaselineFinding(
                bucket_name=bucket,
                status=status,
                found_by=self.tool_name,
                http_status=http,
            ))
        return findings
