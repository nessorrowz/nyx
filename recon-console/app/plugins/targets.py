"""Hosts discovered by earlier plugins that are safe to probe next.

A CIDR target's live hosts come from a fast port scan; a domain target's
hostname IPs come from resolution. Both feed naabu and nmap, so the rule that
filters them through the scope allowlist lives in one place.
"""
from __future__ import annotations

from app.validation import asset_in_scope, current_allowlist

from .base import PluginContext


def discovered_hosts(ctx: PluginContext) -> list[str]:
    """IPs from ctx.assets worth probing: deduped, not the target itself (or a
    name resolving to the target), and inside the scope allowlist when set."""
    allowlist = current_allowlist()
    seen, out = set(), []
    for asset in ctx.assets:
        ip = asset.ip
        if not ip or ip in seen or ip == ctx.target or asset.hostname == ctx.target:
            continue
        if not asset_in_scope(ip, asset.hostname, allowlist):
            ctx.log(f"scope: skipping discovered host {ip} "
                    f"({asset.hostname or 'no hostname'}) - outside the allowlist")
            continue
        seen.add(ip)
        out.append(ip)
    return out
