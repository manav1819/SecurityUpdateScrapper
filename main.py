#!/usr/bin/env python3
"""
Security Advisory Monitor — main entry point.

Orchestrates the full pipeline:
  1. Poll each enabled source on a schedule
  2. Run analysis (detect new + updated advisories)
  3. Persist results to SQLite
  4. Send alerts to Discord

Usage:
    python main.py              # normal mode — runs forever
    python main.py --once       # single poll cycle then exit (good for testing)
    python main.py --dry-run    # poll + analyse but don't post to Discord
"""

import argparse
import asyncio
import logging
import os
import signal
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List

# Load .env if python-dotenv is available (optional convenience)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import config
from analysis.engine import analyse, UpdateDelta
from collectors.base import Advisory, BaseCollector
from collectors.cisa_kev import CisaKevCollector
from collectors.msrc import MsrcCollector
from collectors.cisco import CiscoCollector
from discord_bot.bot import AlertBot
from storage.database import Database

# ──────────────────────────────────────────────
# Logging setup
# ──────────────────────────────────────────────
LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
LOG_FILE = config.LOG_DIR / "monitor.log"


def setup_logging() -> None:
    root = logging.getLogger()
    root.setLevel(logging.INFO)

    # Console handler
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(logging.Formatter(LOG_FORMAT))
    root.addHandler(console)

    # File handler (rotating would be nice but we keep it simple)
    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setFormatter(logging.Formatter(LOG_FORMAT))
    root.addHandler(fh)


logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Collector registry
# ──────────────────────────────────────────────
def get_enabled_collectors() -> List[BaseCollector]:
    """Instantiate only the collectors that are enabled in config."""
    registry = {
        "cisa_kev": CisaKevCollector,
        "msrc":     MsrcCollector,
        "cisco":    CiscoCollector,
    }
    collectors = []
    for name, cls in registry.items():
        if config.SOURCES_ENABLED.get(name, False):
            collectors.append(cls())
            logger.info("Source enabled: %s", name)
        else:
            logger.info("Source disabled: %s", name)
    return collectors


# ──────────────────────────────────────────────
# Single poll cycle
# ──────────────────────────────────────────────
async def poll_cycle(
    collectors: List[BaseCollector],
    db: Database,
    bot: AlertBot | None,
    dry_run: bool = False,
) -> None:
    """
    Execute one complete poll-analyse-alert cycle for all collectors.

    This runs the blocking HTTP fetches in a thread pool so the
    asyncio event loop (and the Discord bot) stays responsive.
    """
    loop = asyncio.get_running_loop()

    for collector in collectors:
        source = collector.source_name
        logger.info("── Polling %s ──", source)

        try:
            # Run the synchronous fetch() in a thread
            advisories: List[Advisory] = await loop.run_in_executor(
                None, collector.fetch
            )
        except Exception as exc:
            logger.error("Collector %s crashed: %s", source, exc, exc_info=True)
            continue

        if not advisories:
            logger.info("%s returned 0 advisories.", source)
            continue

        # Analyse against stored data
        new_advs, updated_deltas = analyse(advisories, db)

        # Persist everything (including unchanged — updates last_seen)
        db.upsert_batch(advisories)

        # Post alerts
        if dry_run:
            logger.info(
                "[DRY RUN] Would alert: %d new, %d updated from %s",
                len(new_advs), len(updated_deltas), source,
            )
            for a in new_advs:
                logger.info("  NEW  %s — %s", a.advisory_id, a.title[:80])
            for d in updated_deltas:
                sev = (f" (severity {d.old_severity}→{d.new_severity})"
                       if d.severity_changed else "")
                logger.info("  UPD  %s — %s%s",
                            d.advisory.advisory_id, d.advisory.title[:80], sev)
        elif bot is not None:
            for adv in new_advs:
                await bot.send_new_alert(adv)
                await asyncio.sleep(0.5)  # gentle rate limit on Discord API

            for delta in updated_deltas:
                await bot.send_update_alert(delta)
                await asyncio.sleep(0.5)

    logger.info("Poll cycle complete at %s", datetime.now(timezone.utc).isoformat())


# ──────────────────────────────────────────────
# Scheduling loop
# ──────────────────────────────────────────────
async def schedule_loop(
    collectors: List[BaseCollector],
    db: Database,
    bot: AlertBot | None,
    dry_run: bool = False,
) -> None:
    """Run poll_cycle repeatedly on the configured interval."""
    while True:
        try:
            await poll_cycle(collectors, db, bot, dry_run)
        except Exception as exc:
            logger.error("Unhandled error in poll cycle: %s", exc, exc_info=True)

        logger.info(
            "Sleeping %d seconds until next poll …",
            config.POLL_INTERVAL_SECONDS,
        )
        await asyncio.sleep(config.POLL_INTERVAL_SECONDS)


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────
async def async_main(args: argparse.Namespace) -> None:
    setup_logging()
    logger.info("=" * 60)
    logger.info("Security Advisory Monitor starting up")
    logger.info("=" * 60)

    # Validate Discord config (unless dry-run)
    bot: AlertBot | None = None
    if not args.dry_run:
        if not config.DISCORD_BOT_TOKEN:
            logger.error(
                "DISCORD_BOT_TOKEN is not set.  "
                "Run with --dry-run to test without Discord, "
                "or set the token in .env."
            )
            sys.exit(1)
        if config.DISCORD_CHANNEL_NEW == 0 or config.DISCORD_CHANNEL_UPDATED == 0:
            logger.error(
                "DISCORD_CHANNEL_NEW and DISCORD_CHANNEL_UPDATED must both be set."
            )
            sys.exit(1)

    db = Database(config.DB_PATH)
    collectors = get_enabled_collectors()

    if not collectors:
        logger.error("No sources are enabled.  Check SOURCES_ENABLED in config.py.")
        sys.exit(1)

    if args.dry_run:
        logger.info("Running in DRY-RUN mode (no Discord messages).")
        if args.once:
            await poll_cycle(collectors, db, bot=None, dry_run=True)
        else:
            await schedule_loop(collectors, db, bot=None, dry_run=True)
        db.close()
        return

    # Start the Discord bot in the background
    bot = AlertBot()

    async def start_bot():
        await bot.start(config.DISCORD_BOT_TOKEN)

    bot_task = asyncio.create_task(start_bot())

    # Wait for the bot to be fully connected
    try:
        await asyncio.wait_for(bot.wait_until_really_ready(), timeout=30)
    except asyncio.TimeoutError:
        logger.error("Discord bot failed to connect within 30 seconds.")
        bot_task.cancel()
        sys.exit(1)

    # Run the polling loop (or once)
    try:
        if args.once:
            await poll_cycle(collectors, db, bot)
        else:
            await schedule_loop(collectors, db, bot)
    except asyncio.CancelledError:
        logger.info("Shutting down …")
    finally:
        await bot.close()
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Security Advisory Monitor — poll, analyse, alert."
    )
    parser.add_argument(
        "--once", action="store_true",
        help="Run a single poll cycle then exit.",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Poll and analyse but do not post to Discord.",
    )
    args = parser.parse_args()

    # Handle Ctrl-C gracefully
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        logger.info("Interrupted by user.  Bye!")


if __name__ == "__main__":
    main()
