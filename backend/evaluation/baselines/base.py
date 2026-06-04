"""Base classes + unified output schema for baseline tool adapters.

All adapters subclass :class:`BaselineAdapter`, implement ``_run`` (async), and
yield a stream of :class:`BaselineFinding` records. The framework handles
timing, timeout enforcement, error capture, and normalization.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional, Sequence

logger = logging.getLogger(__name__)


class ToolStatus(str, Enum):
    """Unified per-finding verdict emitted by every adapter."""

    EXPOSED = "EXPOSED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    UNKNOWN = "UNKNOWN"


@dataclass
class BaselineFinding:
    """A single bucket report in the unified schema required by §3 of the spec."""

    bucket_name: str
    status: ToolStatus
    found_by: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    runtime_seconds: float = 0.0
    http_status: Optional[int] = None
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class BaselineRunResult:
    """Result of running a single adapter against one target set."""

    tool_name: str
    target: str
    findings: List[BaselineFinding]
    total_runtime_seconds: float
    error: Optional[str] = None
    binary_available: bool = True
    invocation_args: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "tool_name": self.tool_name,
            "target": self.target,
            "findings": [f.as_dict() for f in self.findings],
            "total_runtime_seconds": self.total_runtime_seconds,
            "error": self.error,
            "binary_available": self.binary_available,
            "invocation_args": self.invocation_args,
        }


class BaselineAdapter(ABC):
    """Abstract base for a third-party bucket-discovery tool.

    Subclasses must set :attr:`tool_name` and :attr:`binary_name`, and implement
    :meth:`_run` returning a list of :class:`BaselineFinding`.
    """

    tool_name: str = "abstract"
    binary_name: Optional[str] = None
    default_timeout_seconds: float = 300.0

    def __init__(self, timeout_seconds: Optional[float] = None) -> None:
        self.timeout_seconds = timeout_seconds or self.default_timeout_seconds

    def is_available(self) -> bool:
        """Return True when the underlying binary is on ``PATH``."""
        if self.binary_name is None:
            return True
        return shutil.which(self.binary_name) is not None

    async def run(self, target: str, candidates: Sequence[str]) -> BaselineRunResult:
        """Run the adapter against ``candidates`` for ``target``, with uniform
        timing/timeout/error handling so every run has comparable numbers.
        """
        start = time.perf_counter()
        if not self.is_available():
            return BaselineRunResult(
                tool_name=self.tool_name,
                target=target,
                findings=[],
                total_runtime_seconds=0.0,
                error=f"Binary '{self.binary_name}' not found on PATH — adapter skipped.",
                binary_available=False,
            )
        try:
            findings = await asyncio.wait_for(
                self._run(target=target, candidates=list(candidates)),
                timeout=self.timeout_seconds,
            )
            runtime = time.perf_counter() - start
            for f in findings:
                # Backfill the runtime on each finding if the adapter didn't set it.
                if f.runtime_seconds == 0.0:
                    f.runtime_seconds = runtime
            return BaselineRunResult(
                tool_name=self.tool_name,
                target=target,
                findings=findings,
                total_runtime_seconds=runtime,
            )
        except asyncio.TimeoutError:
            return BaselineRunResult(
                tool_name=self.tool_name,
                target=target,
                findings=[],
                total_runtime_seconds=self.timeout_seconds,
                error=f"Timed out after {self.timeout_seconds:.0f}s",
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Adapter %s failed on %s", self.tool_name, target)
            return BaselineRunResult(
                tool_name=self.tool_name,
                target=target,
                findings=[],
                total_runtime_seconds=time.perf_counter() - start,
                error=f"{type(exc).__name__}: {exc}",
            )

    @abstractmethod
    async def _run(self, target: str, candidates: List[str]) -> List[BaselineFinding]:
        """Concrete tool invocation — must be overridden."""
        raise NotImplementedError
