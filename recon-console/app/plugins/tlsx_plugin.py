"""tlsx (ProjectDiscovery): fast TLS certificate harvesting.

Runs against discovered TLS-looking services and records one finding per
certificate: subject, issuer, SANs, TLS version, cipher and expiry. Expired or
soon-to-expire certificates are raised to medium/low. It is a single Go binary
so it works on Windows too, where testssl.sh (bash + hexdump + dig) cannot
run; the two plugins dispatch on the same TLS service heuristic.
"""
from __future__ import annotations
import json
import os
from datetime import datetime, timedelta, timezone

from .base import FindingData, Plugin, PluginContext, PluginResult
from .tls import tls_targets

EXPIRY_WARN_DAYS = 30


def cert_severity(not_after: str) -> tuple[str, str]:
    """(severity, note) for a certificate's notAfter timestamp."""
    if not not_after:
        return "info", ""
    try:
        expires = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
    except ValueError:
        return "info", ""
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if expires <= now:
        return "medium", "expired"
    if expires <= now + timedelta(days=EXPIRY_WARN_DAYS):
        return "low", "expires soon"
    return "info", ""


class TlsxPlugin(Plugin):
    name = "tlsx"
    binary = "tlsx"
    description = "TLS certificate harvesting"
    version_marker = "projectdiscovery"

    def should_run(self, ctx: PluginContext) -> bool:
        return bool(tls_targets(ctx))

    async def run(self, ctx: PluginContext) -> PluginResult:
        result = PluginResult()
        targets = tls_targets(ctx)
        list_path = os.path.join(ctx.workdir, "tlsx_targets.txt")
        with open(list_path, "w", encoding="utf-8") as fh:
            lines = [f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
                     for ip, port in targets]
            fh.write("\n".join(lines) + "\n")

        ctx.log(f"tlsx: grabbing certificates for {len(targets)} TLS endpoint(s)")
        rc, out, err = await self._exec(
            "tlsx", "-l", list_path, "-json", "-silent", "-nc",
            "-timeout", "5", "-retry", "1", "-c", "25", timeout=300,
        )
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not data.get("probe_status"):
                continue
            host = str(data.get("host") or "").strip()
            ip = str(data.get("ip") or host).strip("[]")
            port = str(data.get("port") or "")
            cn = str(data.get("subject_cn") or "")
            sans = [str(s) for s in (data.get("subject_an") or [])]
            issuer = str(data.get("issuer_cn") or data.get("issuer_dn") or "")
            not_after = str(data.get("not_after") or "")
            severity, note = cert_severity(not_after)
            label = cn or (sans[0] if sans else (host or ip))
            detail = (
                f"issuer={issuer} sans={','.join(sans)} "
                f"tls={data.get('tls_version', '')} cipher={data.get('cipher', '')} "
                f"not_after={not_after}"
            )
            if data.get("self_signed"):
                detail += " self-signed"
            title = f"TLS certificate: {label} on {ip}:{port}"
            if note:
                title += f" ({note})"
            result.findings.append(FindingData(
                title=title, detail=detail[:500], severity=severity,
                source_tool="tlsx", asset_ip=ip,
            ))
        ctx.log(f"tlsx: {len(result.findings)} certificate(s) collected")
        return result
