"""
Content hashing for change detection.

We build a deterministic hash from the fields that matter so that
if *anything* changes (title, severity, description …) we detect it
as an update, while field ordering or whitespace differences don't
cause false positives.
"""

import hashlib
import json
from typing import Dict, Any


def compute_hash(fields: Dict[str, Any]) -> str:
    """
    Return a hex SHA-256 digest of the given dict.

    The dict is JSON-serialised with sorted keys so the hash is
    deterministic regardless of insertion order.
    """
    canonical = json.dumps(fields, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
