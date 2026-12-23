"""nuclei (ProjectDiscovery): template-based vulnerability identification.

Two passes: live web endpoints run the default template set (low+ severity, so
info-severity fingerprints are filtered out), and discovered non-web TCP services
run the `network` template subset (SMB, RDP, database CVEs, ...). DoS and fuzz
tags are always excluded - this is identification, not exploitation.

Interactsh is off by default: out-of-band callbacks would send engagement data
to a third-party server, so OAST templates are skipped by nuclei itself. Set
RECON_NUCLEI_OAST=1 to enable it (lab/HTB targets only). Custom templates are
run alongside the default set via RECON_NUCLEI_TEMPLATES (path list, os.pathsep
separated). Templates must be installed once (`nuclei -update-templates`);
without them nuclei exits non-zero and the plugin logs that hint instead of
failing the step.
"""
from __future__ import annotations
import json
import os

from .base import FindingData, Plugin, PluginContext, PluginResult
from .web import WEB_NAMES, WEB_PORTS, host_of, web_endpoints

MAX_FINDINGS = 300
SEVERITIES = {"critical", "high", "medium", "low", "info"}
DEFAULT_TEMPLATES_DIR = os.path.join(os.path.expanduser("~"), "nuclei-templates")


def _oast_enabled() -> bool:
    return os.environ.get("RECON_NUCLEI_OAST", "").strip().lower() in {"1", "true", "yes", "on"}


def _custom_templates() -> list[str]:
    raw = os.environ.get("RECON_NUCLEI_TEMPLATES", "").strip()
    if not raw:
        return []
    return [p.strip() for p in raw.split(os.pathsep) if p.strip()]


def _network_template_dir() -> str:
    path = os.path.join(DEFAULT_TEMPLATES_DIR, "network")
    return path if os.path.isdir(path) else ""


def _network_targets(ctx: PluginContext) -> list[str]:
    """host:port for every discovered non-web TCP service, deduped."""
    targets, seen = [], set()
    for asset in ctx.assets:
        host = f"[{asset.ip}]" if ":" in asset.ip else asset.ip
        for s in asset.services:
            if s.port <= 0:
                continue
            if s.port in WEB_PORTS or s.name in WEB_NAMES:
                continue
            if s.protocol and s.protocol != "tcp":
                continue
            target = f"{host}:{s.port}"
            if target not in seen:
                seen.add(target)
                targets.append(target)
    return targets


def _collect_matches(out: str, matches: dict[tuple[str, str], dict]) -> None:
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        template_id = str(data.get("template-id") or data.get("templateID") or "").strip()
        matched_at = str(data.get("matched-at") or data.get("host") or "").strip()
        if not template_id:
            continue
        matches.setdefault((template_id, matched_at), data)


class NucleiPlugin(Plugin):
    name = "nuclei"
    binary = "nuclei"
    description = "Template-based vulnerability detection (CVE/misconfig)"

    def should_run(self, ctx: PluginContext) -> bool:
        return bool(web_endpoints(ctx) or _network_targets(ctx))

    def _common_args(self) -> list[str]:
        args = ["-j", "-silent", "-nc",
                "-severity", "low,medium,high,critical",
                "-duc", "-etags", "dos,fuzz",
                "-timeout", "10", "-retries", "1", "-rl", "150", "-c", "25"]
        if not _oast_enabled():
            args.append("-ni")
        return args

    @staticmethod
    def _failure_hint(rc: int, out: str, err: str, ctx: PluginContext) -> bool:
        """Log why a pass produced nothing; return True when it failed."""
        if rc == 0 or out.strip():
            return False
        tail = next((ln.strip() for ln in reversed(err.splitlines()) if ln.strip()), "")
        hint = " (install templates with: nuclei -update-templates)" \
            if "no templates" in err.lower() else ""
        ctx.log(f"nuclei: exited {rc}: {tail[:200]}{hint}")
        return True

    async def run(self, ctx: PluginContext) -> PluginResult:
        result = PluginResult()
        matches: dict[tuple[str, str], dict] = {}
        if _oast_enabled():
            ctx.log("nuclei: interactsh enabled (RECON_NUCLEI_OAST)")

        endpoints = web_endpoints(ctx)
        if endpoints:
            list_path = os.path.join(ctx.workdir, "nuclei_targets.txt")
            with open(list_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(endpoints) + "\n")
            ctx.log(f"nuclei: scanning {len(endpoints)} web endpoint(s)")
            rc, out, err = await self._exec(
                "nuclei", "-l", list_path, *self._common_args(), timeout=900,
            )
            self._failure_hint(rc, out, err, ctx)
            _collect_matches(out, matches)

        services = _network_targets(ctx)
        if services:
            network_dir = _network_template_dir()
            if not network_dir:
                ctx.log("nuclei: network templates not found; skipping service pass")
            else:
                net_path = os.path.join(ctx.workdir, "nuclei_services.txt")
                with open(net_path, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(services) + "\n")
                ctx.log(f"nuclei: scanning {len(services)} service(s) with network templates")
                rc, out, err = await self._exec(
                    "nuclei", "-l", net_path, "-t", network_dir,
                    *self._common_args(), timeout=600,
                )
                self._failure_hint(rc, out, err, ctx)
                _collect_matches(out, matches)

        custom = _custom_templates()
        targets = endpoints or services
        if custom and targets:
            custom_path = os.path.join(ctx.workdir, "nuclei_custom_targets.txt")
            with open(custom_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(targets) + "\n")
            custom_args: list[str] = ["nuclei", "-l", custom_path]
            for path in custom:
                custom_args += ["-t", path]
            ctx.log(f"nuclei: scanning {len(targets)} target(s) with custom templates")
            rc, out, err = await self._exec(
                *custom_args, *self._common_args(), timeout=600,
            )
            self._failure_hint(rc, out, err, ctx)
            _collect_matches(out, matches)

        items = list(matches.values())
        for data in items[:MAX_FINDINGS]:
            template_id = str(data.get("template-id") or data.get("templateID") or "").strip()
            info = data.get("info") if isinstance(data.get("info"), dict) else {}
            name = str(info.get("name") or template_id).strip()
            severity = str(info.get("severity") or "info").lower()
            if severity not in SEVERITIES:
                severity = "info"
            matched_at = str(data.get("matched-at") or data.get("host") or "").strip()

            classification = info.get("classification") \
                if isinstance(info.get("classification"), dict) else {}
            cves = classification.get("cve-id") or []
            if isinstance(cves, str):
                cves = [cves]

            parts = [f"matched={matched_at}"] if matched_at else []
            if cves:
                parts.append(f"cve={', '.join(str(c) for c in cves)}")
            description = str(info.get("description") or "").strip()
            if description:
                parts.append(description)
            extracted = data.get("extracted-results") or []
            if isinstance(extracted, list) and extracted:
                parts.append(f"extracted={', '.join(str(e) for e in extracted[:5])}")
            reference = info.get("reference") or []
            if isinstance(reference, list) and reference:
                parts.append(f"ref={reference[0]}")

            result.findings.append(FindingData(
                title=f"{name} [{template_id}]",
                detail=" | ".join(parts)[:500],
                severity=severity,
                source_tool="nuclei",
                asset_ip=host_of(matched_at) if matched_at else "",
            ))

        if len(items) > MAX_FINDINGS:
            result.findings.append(FindingData(
                title=f"Nuclei matches truncated ({len(items)} found)",
                detail=f"first {MAX_FINDINGS} matches kept",
                severity="info", source_tool="nuclei",
            ))

        counts: dict[str, int] = {}
        for f in result.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        summary = ", ".join(f"{counts[s]} {s}" for s in
                            ("critical", "high", "medium", "low", "info") if s in counts)
        ctx.log(f"nuclei: {len(items)} match(es)" + (f" ({summary})" if summary else ""))
        return result
