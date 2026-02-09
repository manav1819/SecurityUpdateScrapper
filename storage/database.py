"""
SQLite storage layer for advisory metadata.

Schema
------
advisories
    advisory_id   TEXT     -- e.g. CVE-2024-12345 or cisco-sa-xxx
    source        TEXT     -- cisa_kev | msrc | cisco
    title         TEXT
    severity      TEXT
    affected_product TEXT
    published_date   TEXT
    last_modified_date TEXT
    url           TEXT
    content_hash  TEXT     -- SHA-256 of the normalised content fields
    first_seen    TEXT     -- ISO-8601 timestamp when we first stored it
    last_seen     TEXT     -- ISO-8601 timestamp of most recent poll

    PRIMARY KEY (advisory_id, source)

We deliberately keep the schema flat and simple.  One table, no
foreign keys, no ORM.  Queries hit at most a few thousand rows even
after years of operation, so SQLite is more than sufficient.
"""

import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, List

from collectors.base import Advisory

logger = logging.getLogger(__name__)


class Database:
    """Thin wrapper around a SQLite database for advisory storage."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row          # rows behave like dicts
        self.conn.execute("PRAGMA journal_mode=WAL")  # safer concurrent access
        self._create_tables()
        logger.info("Database ready at %s", db_path)

    # ── schema ────────────────────────────────────────────

    def _create_tables(self) -> None:
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id        TEXT    NOT NULL,
                source             TEXT    NOT NULL,
                title              TEXT,
                severity           TEXT,
                affected_product   TEXT,
                published_date     TEXT,
                last_modified_date TEXT,
                url                TEXT,
                content_hash       TEXT    NOT NULL,
                first_seen         TEXT    NOT NULL,
                last_seen          TEXT    NOT NULL,
                PRIMARY KEY (advisory_id, source)
            );

            CREATE INDEX IF NOT EXISTS idx_source
                ON advisories(source);

            CREATE INDEX IF NOT EXISTS idx_content_hash
                ON advisories(content_hash);
        """)
        self.conn.commit()

    # ── queries ───────────────────────────────────────────

    def get_advisory(
        self, advisory_id: str, source: str
    ) -> Optional[Dict[str, Any]]:
        """Return the stored row for a given (advisory_id, source) or None."""
        row = self.conn.execute(
            "SELECT * FROM advisories WHERE advisory_id = ? AND source = ?",
            (advisory_id, source),
        ).fetchone()
        if row is None:
            return None
        return dict(row)

    def upsert(self, adv: Advisory) -> None:
        """
        Insert a new advisory or update an existing one.

        On conflict (same advisory_id + source) we update every field
        *except* first_seen, which preserves the original discovery time.
        """
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            """
            INSERT INTO advisories (
                advisory_id, source, title, severity, affected_product,
                published_date, last_modified_date, url,
                content_hash, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(advisory_id, source) DO UPDATE SET
                title              = excluded.title,
                severity           = excluded.severity,
                affected_product   = excluded.affected_product,
                published_date     = excluded.published_date,
                last_modified_date = excluded.last_modified_date,
                url                = excluded.url,
                content_hash       = excluded.content_hash,
                last_seen          = excluded.last_seen
            """,
            (
                adv.advisory_id, adv.source, adv.title, adv.severity,
                adv.affected_product, adv.published_date,
                adv.last_modified_date, adv.url,
                adv.content_hash, now, now,
            ),
        )
        self.conn.commit()

    def upsert_batch(self, advisories: List[Advisory]) -> None:
        """Persist a list of advisories efficiently inside a single transaction."""
        now = datetime.now(timezone.utc).isoformat()
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO advisories (
                    advisory_id, source, title, severity, affected_product,
                    published_date, last_modified_date, url,
                    content_hash, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(advisory_id, source) DO UPDATE SET
                    title              = excluded.title,
                    severity           = excluded.severity,
                    affected_product   = excluded.affected_product,
                    published_date     = excluded.published_date,
                    last_modified_date = excluded.last_modified_date,
                    url                = excluded.url,
                    content_hash       = excluded.content_hash,
                    last_seen          = excluded.last_seen
                """,
                [
                    (
                        a.advisory_id, a.source, a.title, a.severity,
                        a.affected_product, a.published_date,
                        a.last_modified_date, a.url,
                        a.content_hash, now, now,
                    )
                    for a in advisories
                ],
            )
        logger.debug("Upserted %d advisories.", len(advisories))

    def close(self) -> None:
        self.conn.close()
