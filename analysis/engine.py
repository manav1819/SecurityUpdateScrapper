"""
Analysis engine: detect new advisories and silent updates.

This module compares a freshly collected list of Advisory objects
against what's already in the database.  It produces two lists:

  - **new_advisories**: advisory_id not seen before
  - **updated_advisories**: advisory_id exists but content_hash changed

For updated advisories we also check whether the severity changed so
the Discord alert can highlight that explicitly.
"""

import logging
from dataclasses import dataclass
from typing import List, Optional, Tuple

from collectors.base import Advisory
from storage.database import Database

logger = logging.getLogger(__name__)


@dataclass
class UpdateDelta:
    """Describes what changed in an updated advisory."""
    advisory: Advisory
    old_severity: Optional[str] = None
    new_severity: Optional[str] = None

    @property
    def severity_changed(self) -> bool:
        return (
            self.old_severity is not None
            and self.new_severity is not None
            and self.old_severity != self.new_severity
        )


def analyse(
    advisories: List[Advisory],
    db: Database,
) -> Tuple[List[Advisory], List[UpdateDelta]]:
    """
    Compare *advisories* against stored records.

    Returns (new_list, updated_list).  Both lists may be empty.
    After calling this function the caller should persist the
    advisories via db.upsert().
    """
    new_list: List[Advisory] = []
    updated_list: List[UpdateDelta] = []

    for adv in advisories:
        existing = db.get_advisory(adv.advisory_id, adv.source)

        if existing is None:
            # Never seen before → new
            new_list.append(adv)
            continue

        old_hash = existing["content_hash"]
        if adv.content_hash != old_hash:
            # Same ID, different content → update detected
            delta = UpdateDelta(
                advisory=adv,
                old_severity=existing.get("severity"),
                new_severity=adv.severity,
            )
            updated_list.append(delta)

        # If hash matches we simply touch last_seen (done in upsert)

    logger.info(
        "Analysis complete: %d new, %d updated out of %d checked.",
        len(new_list), len(updated_list), len(advisories),
    )
    return new_list, updated_list
