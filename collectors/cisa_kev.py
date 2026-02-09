"""
Collector for the CISA Known Exploited Vulnerabilities (KEV) catalog.

Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
Feed :  Static JSON file updated by CISA when new CVEs are added.

The JSON structure looks like:
{
  "title": "...",
  "catalogVersion": "...",
  "dateReleased": "...",
  "count": 1234,
  "vulnerabilities": [
    {
      "cveID": "CVE-2024-xxxxx",
      "vendorProject": "Microsoft",
      "product": "Windows",
      "vulnerabilityName": "...",
      "dateAdded": "2024-01-15",
      "shortDescription": "...",
      "requiredAction": "...",
      "dueDate": "2024-02-05",
      "knownRansomwareCampaignUse": "Known",
      "notes": ""
    },
    ...
  ]
}

We treat each vulnerability entry as one advisory.
"""

import logging
from typing import List

import config
from collectors.base import Advisory, BaseCollector
from utils.http_client import get

logger = logging.getLogger(__name__)


class CisaKevCollector(BaseCollector):
    source_name = "cisa_kev"

    def fetch(self) -> List[Advisory]:
        logger.info("Fetching CISA KEV catalog …")
        resp = get(config.CISA_KEV_URL)
        if resp is None:
            logger.warning("CISA KEV fetch returned no response.")
            return []

        try:
            data = resp.json()
        except ValueError:
            logger.error("CISA KEV response is not valid JSON.")
            return []

        vulns = data.get("vulnerabilities", [])
        logger.info("CISA KEV: %d vulnerabilities in catalog.", len(vulns))

        advisories: List[Advisory] = []
        for v in vulns:
            try:
                cve_id = v.get("cveID", "UNKNOWN")
                advisories.append(Advisory(
                    advisory_id=cve_id,
                    title=v.get("vulnerabilityName", cve_id),
                    severity=self._ransomware_severity(v),
                    affected_product=f"{v.get('vendorProject', '?')} {v.get('product', '?')}",
                    published_date=self._safe_date(v.get("dateAdded")),
                    last_modified_date=self._safe_date(v.get("dateAdded")),
                    url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    source=self.source_name,
                ))
            except Exception as exc:
                logger.warning("Skipping bad CISA KEV entry: %s", exc)

        return advisories

    # ── helpers ────────────────────────────────────────────
    @staticmethod
    def _ransomware_severity(vuln: dict) -> str:
        """
        CISA KEV doesn't include a CVSS score directly, but it does flag
        whether the vulnerability is used in ransomware campaigns.
        We map that to a pseudo-severity so alerts are still useful.
        """
        rw = vuln.get("knownRansomwareCampaignUse", "Unknown")
        if rw == "Known":
            return "Critical"
        return "High"  # everything in KEV is actively exploited
