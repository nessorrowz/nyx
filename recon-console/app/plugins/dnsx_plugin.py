"""dnsx (ProjectDiscovery): resolve discovered hostnames to IP addresses.

Consumes the hostnames channel (subfinder output, or the target itself when it
is a hostname) and turns live names into assets, so discovery tools downstream
can scan them. Names with no A/AAAA record become neither assets nor findings -
only the resolved/total counts are logged. Wildcard answers are filtered with
dnsx's own auto-wildcard detection so a wildcard DNS record cannot flood the
asset list with fake subdomains.
"""
from __future__ import annotations
import json
import os

from app.validation import is_hostname_target

from .base import AssetData, FindingData, Plugin, PluginContext, PluginResult


class DnsxPlugin(Plugin):
    name = "dnsx"
    binary = "dnsx"
    description = "DNS resolution and hostname enrichment"
    version_marker = "projectdiscovery"

    def _input_hostnames(self, ctx: PluginContext) -> list[str]:
        names: list[str] = []
        target = ctx.target
        if is_hostname_target(target) and "." in target:
            names.append(target.lower())
        names.extend(ctx.hostnames)
        seen, out = set(), []
        for name in names:
            name = name.strip().lower()
            if name and name not in seen:
                seen.add(name)
                out.append(name)
        return out

    def should_run(self, ctx: PluginContext) -> bool:
        return bool(self._input_hostnames(ctx))

    async def run(self, ctx: PluginContext) -> PluginResult:
        result = PluginResult()
        names = self._input_hostnames(ctx)
        list_path = os.path.join(ctx.workdir, "dnsx_hosts.txt")
        with open(list_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(names) + "\n")

        ctx.log(f"dnsx: resolving {len(names)} hostname(s)")
        rc, out, err = await self._exec(
            "dnsx", "-l", list_path, "-a", "-aaaa", "-cname", "-json", "-silent",
            "-omit-raw", "-nc", "-auto-wildcard", "-retry", "1", "-timeout", "3s",
            timeout=300,
        )
        resolved = 0
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(data.get("host") or "").strip().lower().rstrip(".")
            ips = [str(a) for a in (data.get("a") or []) + (data.get("aaaa") or [])]
            if not host or not ips:
                continue
            resolved += 1
            for ip in ips:
                result.assets.append(AssetData(ip=ip, hostname=host, status="resolved"))
            cnames = [str(c) for c in (data.get("cname") or [])]
            detail = "ips=" + ", ".join(ips)
            if cnames:
                detail += " cname=" + ", ".join(cnames)
            result.findings.append(FindingData(
                title=f"Host resolves: {host}", detail=detail[:500],
                severity="info", source_tool="dnsx", asset_ip=ips[0],
            ))
        ctx.log(f"dnsx: resolved {resolved} of {len(names)} hostname(s)")
        return result
