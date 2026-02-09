"""
Collector for Cisco Security Advisories.

Source: https://sec.cloudapps.cisco.com/security/center/publicationListing.x

Cisco's public security center exposes a JSON endpoint that returns
paginated advisory listings.  No authentication is required for the
public listing.  We also try the Cisco openVuln RSS/Atom feed as a
fallback.

Each advisory object from the listing typically contains:
  - identifier (e.g. "cisco-sa-xxx-yyy")
  - title
  - severity ("Critical", "High", "Medium", "Informational")
  - firstPublished / lastUpdated
  - url
"""

import logging
import xml.etree.ElementTree as ET
from typing import List

import config
from collectors.base import Advisory, BaseCollector
from utils.http_client import get

logger = logging.getLogger(__name__)


class CiscoCollector(BaseCollector):
    source_name = "cisco"

    def fetch(self) -> List[Advisory]:
        logger.info("Fetching Cisco Security Advisories …")

        # Primary strategy: JSON publication listing
        advisories = self._fetch_json_listing()
        if advisories:
            return advisories

        # Fallback: RSS / Atom feed
        logger.info("Cisco JSON listing returned nothing; trying RSS feed …")
        return self._fetch_rss()

    # ── strategy 1: JSON listing ──────────────────────────

    def _fetch_json_listing(self) -> List[Advisory]:
        """
        Fetch the Cisco publication listing in JSON.

        The endpoint accepts query parameters for pagination and filtering.
        We request the most recent 50 advisories sorted by last-updated.
        """
        params = {
            "limit": 50,
            "offset": 0,
            "sort": "-lastUpdated",   # newest first
        }
        resp = get(
            config.CISCO_ADVISORY_URL,
            params=params,
            headers={"Accept": "application/json"},
        )
        if resp is None:
            return []

        # Cisco may return HTML instead of JSON if the endpoint has changed;
        # handle that gracefully.
        content_type = resp.headers.get("Content-Type", "")
        if "json" not in content_type:
            logger.warning(
                "Cisco listing returned Content-Type=%s, expected JSON. "
                "Falling back to RSS.",
                content_type,
            )
            return []

        try:
            data = resp.json()
        except ValueError:
            logger.error("Cisco listing response is not valid JSON.")
            return []

        # The shape varies; look for common keys
        records = []
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict):
            # Sometimes wrapped in {"advisories": [...]} or similar
            for key in ("advisories", "publications", "results", "documents"):
                if key in data and isinstance(data[key], list):
                    records = data[key]
                    break

        logger.info("Cisco JSON listing: %d records.", len(records))
        return self._parse_records(records)

    def _parse_records(self, records: list) -> List[Advisory]:
        advisories: List[Advisory] = []
        for r in records:
            try:
                adv_id = (
                    r.get("identifier")
                    or r.get("advisoryId")
                    or r.get("id", "UNKNOWN")
                )
                title = r.get("title", r.get("advisoryTitle", adv_id))
                severity = self._normalise_severity(
                    r.get("severity", r.get("sir", "Unknown"))
                )
                product = r.get("product", r.get("productNames", "Cisco Products"))
                if isinstance(product, list):
                    product = ", ".join(product[:5])

                published = self._safe_date(
                    r.get("firstPublished", r.get("publishedDate"))
                )
                modified = self._safe_date(
                    r.get("lastUpdated", r.get("lastModifiedDate")),
                    fallback=published,
                )
                url = r.get("url", r.get("publicationUrl", ""))
                if not url:
                    url = f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{adv_id}"

                advisories.append(Advisory(
                    advisory_id=adv_id,
                    title=title,
                    severity=severity,
                    affected_product=product if product else "Cisco Products",
                    published_date=published,
                    last_modified_date=modified,
                    url=url,
                    source=self.source_name,
                ))
            except Exception as exc:
                logger.warning("Skipping bad Cisco record: %s", exc)
        return advisories

    # ── strategy 2: RSS feed fallback ─────────────────────

    def _fetch_rss(self) -> List[Advisory]:
        """
        Fallback: parse the Cisco RSS/Atom feed.

        Cisco publishes an Atom feed at:
          https://tools.cisco.com/security/center/publicationListing.x
        with Accept: application/atom+xml
        """
        resp = get(
            config.CISCO_ADVISORY_RSS,
            headers={"Accept": "application/atom+xml, application/rss+xml, text/xml"},
        )
        if resp is None:
            return []

        try:
            root = ET.fromstring(resp.content)
        except ET.ParseError:
            logger.error("Failed to parse Cisco RSS/Atom feed XML.")
            return []

        # Handle both Atom and RSS namespaces
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        entries = root.findall("atom:entry", ns) or root.findall(".//item")

        advisories: List[Advisory] = []
        for entry in entries[:50]:  # cap at 50
            try:
                title_el = entry.find("atom:title", ns) or entry.find("title")
                link_el = entry.find("atom:link", ns) or entry.find("link")
                updated_el = entry.find("atom:updated", ns) or entry.find("pubDate")
                id_el = entry.find("atom:id", ns) or entry.find("guid")

                title = title_el.text.strip() if title_el is not None and title_el.text else "Unknown"
                url = ""
                if link_el is not None:
                    url = link_el.get("href", "") or (link_el.text or "").strip()
                adv_id = (id_el.text.strip() if id_el is not None and id_el.text
                          else url.split("/")[-1] if url else "UNKNOWN")
                updated = (updated_el.text.strip() if updated_el is not None and updated_el.text
                           else self._safe_date(None))

                advisories.append(Advisory(
                    advisory_id=adv_id,
                    title=title,
                    severity="Unknown",  # RSS doesn't reliably include severity
                    affected_product="Cisco Products",
                    published_date=updated,
                    last_modified_date=updated,
                    url=url,
                    source=self.source_name,
                ))
            except Exception as exc:
                logger.warning("Skipping bad Cisco RSS entry: %s", exc)

        logger.info("Cisco RSS feed: %d advisories parsed.", len(advisories))
        return advisories

    # ── helpers ────────────────────────────────────────────

    @staticmethod
    def _normalise_severity(raw: str) -> str:
        mapping = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "informational": "Low",
        }
        return mapping.get(raw.strip().lower(), "Unknown")
