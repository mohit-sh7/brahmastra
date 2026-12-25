"""Abstract plugin interface for all Brahmastra check modules."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult


class BaseCheck(ABC):
    """Base class for every check plugin under `scanner/checks/`.

    New modules slot in automatically by defining a subclass of `BaseCheck`
    in any module inside `scanner/checks/`.
    """

    name: str = "base"
    module: str = "Module 0"
    requires_live_target: bool = False
    requires_source: bool = False
    order: int = 50

    def is_applicable(self, ctx: ScanContext) -> bool:
        if self.requires_live_target and not ctx.target_url:
            return False
        if self.requires_source and not ctx.source_path:
            return False
        return True

    @abstractmethod
    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        """Execute check and return Findings (may also append to result.checklist)."""
