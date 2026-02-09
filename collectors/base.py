"""
Base collector interface.

Every source collector inherits from this class and implements `fetch()`.
The return value is always a list of `Advisory` dataclass instances,
giving the rest of the pipeline a uniform shape to work with.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from utils.hashing import compute_hash

logger = logging.getLogger(__name__)


@dataclass
class Advisory:
    """
    Normalised representation of a single security advisory.

    Every collector maps its source-specific fields into this shape.
    `content_hash` is computed automatically from the fields that
    matter for change detection.
    """
    advisory_id: str                # e.g. "CVE-2024-12345" or "cisco-sa-xxx"
    title: str
    severity: str                   # "Critical", "High", "Medium", "Low", "Unknown"
    affected_product: str
    published_date: str             # ISO-8601 string
    last_modified_date: str         # ISO-8601 string
    url: str                        # link to the full advisory page
    source: str                     # "cisa_kev", "msrc", "cisco"
    content_hash: str = field(default="", init=False)

    def __post_init__(self) -> None:
        """Compute the content hash from the fields we want to track."""
        self.content_hash = compute_hash({
            "advisory_id": self.advisory_id,
            "title": self.title,
            "severity": self.severity,
            "affected_product": self.affected_product,
            "published_date": self.published_date,
            "last_modified_date": self.last_modified_date,
            "url": self.url,
        })


class BaseCollector(ABC):
    """Interface that every source-specific collector must implement."""

    source_name: str = "unknown"

    @abstractmethod
    def fetch(self) -> List[Advisory]:
        """
        Fetch advisories from the remote source.

        Must return a (possibly empty) list of Advisory objects.
        Should never raise — catch exceptions internally and log them.
        """
        ...

    @staticmethod
    def _safe_date(value: Optional[str], fallback: Optional[str] = None) -> str:
        """Return *value* if truthy, else *fallback*, else current UTC ISO timestamp."""
        if value:
            return value
        if fallback:
            return fallback
        return datetime.now(timezone.utc).isoformat()
