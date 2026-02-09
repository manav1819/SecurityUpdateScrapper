"""
Discord alerting module.

Uses discord.py to post rich Embed messages into two separate channels:
  - one for NEW advisories
  - one for UPDATED (silently changed) advisories

The bot is run as part of the main event loop.  It exposes two public
coroutines (`send_new_alert`, `send_update_alert`) that the polling
scheduler calls whenever the analysis engine finds something.

Design note: we create the discord.Client *lazily* inside `run_bot()`
so that importing this module never triggers asyncio side-effects.
"""

import asyncio
import logging
from typing import Optional

import discord

import config
from analysis.engine import UpdateDelta
from collectors.base import Advisory

logger = logging.getLogger(__name__)

# ── colour palette for severity levels ────────────────────
SEVERITY_COLOURS = {
    "Critical": discord.Colour.dark_red(),
    "High":     discord.Colour.red(),
    "Important": discord.Colour.red(),     # MSRC uses "Important" = High
    "Medium":   discord.Colour.orange(),
    "Moderate": discord.Colour.orange(),   # MSRC uses "Moderate"
    "Low":      discord.Colour.gold(),
    "Unknown":  discord.Colour.greyple(),
}

SOURCE_LABELS = {
    "cisa_kev": "🛡️ CISA KEV",
    "msrc":     "🪟 Microsoft MSRC",
    "cisco":    "🌐 Cisco",
}


def _severity_colour(severity: str) -> discord.Colour:
    return SEVERITY_COLOURS.get(severity, discord.Colour.greyple())


def _source_label(source: str) -> str:
    return SOURCE_LABELS.get(source, source.upper())


# ── embed builders ────────────────────────────────────────

def build_new_embed(adv: Advisory) -> discord.Embed:
    """Build a Discord Embed for a brand-new advisory."""
    embed = discord.Embed(
        title=f"🆕  {adv.advisory_id}",
        description=adv.title[:4096],  # Discord limit
        colour=_severity_colour(adv.severity),
        url=adv.url,
    )
    embed.add_field(name="Source",    value=_source_label(adv.source), inline=True)
    embed.add_field(name="Severity",  value=adv.severity,             inline=True)
    embed.add_field(name="Product",   value=adv.affected_product[:1024], inline=False)
    embed.add_field(name="Published", value=adv.published_date[:25],  inline=True)
    embed.set_footer(text="Security Advisory Monitor")
    return embed


def build_update_embed(delta: UpdateDelta) -> discord.Embed:
    """Build a Discord Embed for an advisory that was silently updated."""
    adv = delta.advisory
    embed = discord.Embed(
        title=f"🔄  {adv.advisory_id}  — Updated",
        description=adv.title[:4096],
        colour=_severity_colour(adv.severity),
        url=adv.url,
    )
    embed.add_field(name="Source",   value=_source_label(adv.source), inline=True)
    embed.add_field(name="Severity", value=adv.severity,             inline=True)
    embed.add_field(name="Product",  value=adv.affected_product[:1024], inline=False)

    if delta.severity_changed:
        embed.add_field(
            name="⚠️ Severity Changed",
            value=f"`{delta.old_severity}` → `{delta.new_severity}`",
            inline=False,
        )

    embed.add_field(name="Last Modified", value=adv.last_modified_date[:25], inline=True)
    embed.set_footer(text="Security Advisory Monitor • silent update detected")
    return embed


# ── bot class ─────────────────────────────────────────────

class AlertBot(discord.Client):
    """
    Minimal Discord client whose only job is sending embeds.

    We don't register slash commands or react to user messages —
    this is a one-way alerting bot.
    """

    def __init__(self, **kwargs):
        # We only need the minimum intents (no message content, no members)
        intents = discord.Intents.default()
        intents.message_content = False
        super().__init__(intents=intents, **kwargs)
        self._ready_event = asyncio.Event()

    async def on_ready(self) -> None:
        logger.info("Discord bot logged in as %s (id=%s)", self.user, self.user.id)
        self._ready_event.set()

    async def wait_until_really_ready(self) -> None:
        """Block until the bot has connected and identified with Discord."""
        await self._ready_event.wait()

    # ── public send methods ───────────────────────────────

    async def send_new_alert(self, adv: Advisory) -> None:
        """Post an embed to the NEW advisories channel."""
        channel = await self._get_channel(config.DISCORD_CHANNEL_NEW)
        if channel is None:
            return
        embed = build_new_embed(adv)
        try:
            await channel.send(embed=embed)
        except discord.HTTPException as exc:
            logger.error("Failed to send new-advisory embed: %s", exc)

    async def send_update_alert(self, delta: UpdateDelta) -> None:
        """Post an embed to the UPDATED advisories channel."""
        channel = await self._get_channel(config.DISCORD_CHANNEL_UPDATED)
        if channel is None:
            return
        embed = build_update_embed(delta)
        try:
            await channel.send(embed=embed)
        except discord.HTTPException as exc:
            logger.error("Failed to send update-advisory embed: %s", exc)

    async def _get_channel(self, channel_id: int) -> Optional[discord.TextChannel]:
        if channel_id == 0:
            logger.warning("Channel ID is 0 — not configured.  Skipping send.")
            return None
        channel = self.get_channel(channel_id)
        if channel is None:
            # Might not be in cache yet; try fetching
            try:
                channel = await self.fetch_channel(channel_id)
            except discord.NotFound:
                logger.error("Discord channel %d not found.", channel_id)
                return None
            except discord.Forbidden:
                logger.error("Bot lacks access to channel %d.", channel_id)
                return None
        return channel
