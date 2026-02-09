"""
Configuration for the Security Advisory Monitor.

All tuneable settings live here. Environment variables override defaults
where noted (see .env.example for the full list).
"""

import os
from pathlib import Path

# ──────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "advisories.db"
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

# ──────────────────────────────────────────────
# Polling
# ──────────────────────────────────────────────
# How often (in seconds) to check each source.  3 hours = 10 800 s
POLL_INTERVAL_SECONDS = int(os.getenv("POLL_INTERVAL_SECONDS", 10800))

# ──────────────────────────────────────────────
# Enabled sources  (toggle any to False to skip)
# ──────────────────────────────────────────────
SOURCES_ENABLED = {
    "cisa_kev":  os.getenv("ENABLE_CISA_KEV", "true").lower() == "true",
    "msrc":      os.getenv("ENABLE_MSRC", "true").lower() == "true",
    "cisco":     os.getenv("ENABLE_CISCO", "true").lower() == "true",
}

# ──────────────────────────────────────────────
# Source URLs (official public endpoints)
# ──────────────────────────────────────────────
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# MSRC: the Security Update Guide API is public and returns JSON
# We fetch the latest month's updates.  The "api" subdomain is the
# official programmatic endpoint referenced in MSRC documentation.
MSRC_API_BASE = "https://api.msrc.microsoft.com"

# Cisco publishes an openVuln RSS/Atom feed that is publicly accessible
CISCO_ADVISORY_RSS = "https://tools.cisco.com/security/center/publicationListing.x"
# Cisco also provides a public JSON-based search page we can use
CISCO_ADVISORY_URL = "https://sec.cloudapps.cisco.com/security/center/publicationListing.x"

# ──────────────────────────────────────────────
# Discord
# ──────────────────────────────────────────────
DISCORD_BOT_TOKEN = os.getenv("DISCORD_BOT_TOKEN", "")

# Channel IDs – set these in .env to the numeric Discord channel IDs
DISCORD_CHANNEL_NEW = int(os.getenv("DISCORD_CHANNEL_NEW", 0))
DISCORD_CHANNEL_UPDATED = int(os.getenv("DISCORD_CHANNEL_UPDATED", 0))

# ──────────────────────────────────────────────
# HTTP client defaults
# ──────────────────────────────────────────────
REQUEST_TIMEOUT = 30  # seconds
USER_AGENT = "SecAdvisoryMonitor/1.0 (+https://github.com/yourorg/secadvisory-monitor)"

# Rate-limit: minimum seconds between requests to the *same* source
RATE_LIMIT_SECONDS = 5
