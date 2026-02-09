"""
Collector for Microsoft Security Response Center (MSRC) advisories.

Source: https://msrc.microsoft.com/update-guide
API  : https://api.msrc.microsoft.com  (public, no auth required for CVRF)

MSRC publishes monthly "Security Update" releases.  We pull the most
recent release via their CVRF (Common Vulnerability Reporting Framework)
API which returns structured JSON.

Endpoint pattern:
  GET /cvrf/v3.0/updates
      → list of available update IDs   e.g. ["2025-Jan", "2025-Feb"]

  GET /cvrf/v3.0/cvrf/{id}
      → full CVRF document for that release

We fetch the latest two months to reduce the chance of missing an
advisory that was published late in the prior cycle.
"""

import logging
from typing import List, Optional

import config
from collectors.base import Advisory, BaseCollector
from utils.http_client import get

logger = logging.getLogger(__name__)

API_BASE = config.MSRC_API_BASE


class MsrcCollector(BaseCollector):
    source_name = "msrc"

    def fetch(self) -> List[Advisory]:
        logger.info("Fetching MSRC advisories …")

        # Step 1 — find available update IDs (e.g. "2025-Feb")
        update_ids = self._get_update_ids()
        if not update_ids:
            logger.warning("No MSRC update IDs returned.")
            return []

        # Take the two most recent releases
        recent = update_ids[:2]
        logger.info("MSRC: pulling releases %s", recent)

        advisories: List[Advisory] = []
        for uid in recent:
            advs = self._fetch_release(uid)
            advisories.extend(advs)

        logger.info("MSRC: collected %d advisories total.", len(advisories))
        return advisories

    # ── internal helpers ──────────────────────────────────

    def _get_update_ids(self) -> List[str]:
        """Return a list of MSRC update IDs, most recent first."""
        resp = get(
            f"{API_BASE}/cvrf/v3.0/updates",
            headers={"Accept": "application/json"},
        )
        if resp is None:
            return []
        try:
            data = resp.json()
            # The response is {"value": [{"ID": "2025-Feb", ...}, ...]}
            items = data.get("value", [])
            # Sort descending by ID so newest is first
            ids = sorted(
                [item["ID"] for item in items if "ID" in item],
                reverse=True,
            )
            return ids
        except (ValueError, KeyError) as exc:
            logger.error("Failed to parse MSRC update list: %s", exc)
            return []

    def _fetch_release(self, update_id: str) -> List[Advisory]:
        """Fetch one CVRF release and extract individual vulnerability entries."""
        resp = get(
            f"{API_BASE}/cvrf/v3.0/cvrf/{update_id}",
            headers={"Accept": "application/json"},
        )
        if resp is None:
            return []

        try:
            doc = resp.json()
        except ValueError:
            logger.error("MSRC CVRF for %s is not valid JSON.", update_id)
            return []

        vulns = doc.get("Vulnerability", [])
        advisories: List[Advisory] = []

        for v in vulns:
            try:
                cve = v.get("CVE", "UNKNOWN")
                title = v.get("Title", {}).get("Value", cve)
                severity = self._extract_severity(v)
                products = self._extract_products(v, doc)
                published = self._safe_date(
                    doc.get("DocumentTracking", {}).get("InitialReleaseDate")
                )
                modified = self._safe_date(
                    doc.get("DocumentTracking", {}).get("CurrentReleaseDate"),
                    fallback=published,
                )
                url = f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"

                advisories.append(Advisory(
                    advisory_id=cve,
                    title=title,
                    severity=severity,
                    affected_product=products,
                    published_date=published,
                    last_modified_date=modified,
                    url=url,
                    source=self.source_name,
                ))
            except Exception as exc:
                logger.warning("Skipping bad MSRC entry in %s: %s", update_id, exc)

        return advisories

    @staticmethod
    def _extract_severity(vuln: dict) -> str:
        """Pull the worst-case severity from the CVSS score sets or threat info."""
        # Try Threats → Impact → Severity
        for threat in vuln.get("Threats", []):
            desc = threat.get("Description", {}).get("Value", "")
            if desc in ("Critical", "Important", "Moderate", "Low"):
                return desc

        # Fallback: look at CVSSScoreSets
        for score_set in vuln.get("CVSSScoreSets", []):
            base = score_set.get("BaseScore", 0)
            if base >= 9.0:
                return "Critical"
            if base >= 7.0:
                return "High"
            if base >= 4.0:
                return "Medium"
            return "Low"

        return "Unknown"

    @staticmethod
    def _extract_products(vuln: dict, doc: dict) -> str:
        """
        Return a comma-separated string of affected product names.

        The CVRF doc has a ProductTree with FullProductName entries
        keyed by ProductID.  Each vulnerability references them.
        """
        # Build a quick lookup: ProductID → FullProductName
        tree = doc.get("ProductTree", {})
        product_map = {}
        for branch in tree.get("Branch", []):
            for item in branch.get("Items", []):
                pid = item.get("ProductID", "")
                name = item.get("Value", pid)
                product_map[pid] = name

        # Collect product IDs referenced in this vulnerability's statuses
        product_ids = set()
        for status in vuln.get("ProductStatuses", []):
            product_ids.update(status.get("ProductID", []))

        names = [product_map.get(pid, pid) for pid in list(product_ids)[:5]]
        if not names:
            return "Microsoft Products"
        result = ", ".join(names)
        if len(product_ids) > 5:
            result += f" (+{len(product_ids) - 5} more)"
        return result
