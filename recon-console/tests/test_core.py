"""Core pipeline tests: no tools, no web server, no network.

    cd recon-console && python -m unittest discover -s tests

These cover the parts that are easy to break and expensive to notice:
normalisation of a tool's output, the feed-forward/merge behaviour of the
result store, per-plugin failure isolation, and the subprocess timeout path.
"""
import asyncio
import json
import os
import sys
import tempfile
import unittest

os.environ["RECON_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlmodel import select  # noqa: E402

from app import jobs  # noqa: E402
from app.db import init_db, get_session  # noqa: E402
from app.models import Asset, Finding, Project, ScanJob, Service  # noqa: E402
from app.plugins import registry  # noqa: E402
from app.plugins.base import (  # noqa: E402
    AssetData, FindingData, Plugin, PluginContext, PluginResult, ServiceData,
)
from app.plugins.nmap_plugin import NmapPlugin  # noqa: E402
from app.validation import (  # noqa: E402
    enforce_scope, normalize_target, parse_allowlist,
)

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="localhost"/></hostnames>
<ports>
<port protocol="tcp" portid="8080"><state state="open"/>
  <service name="http" product="SimpleHTTP" version="0.6"/></port>
<port protocol="tcp" portid="445"><state state="closed"/>
  <service name="microsoft-ds"/></port>
</ports>
<os><osmatch name="Linux 5.0"/></os></host>
<host><status state="down"/><address addr="127.0.0.2" addrtype="ipv4"/></host>
</nmaprun>"""


class BoomPlugin(Plugin):
    name = "boom"
    binary = "python"

    async def run(self, ctx: PluginContext) -> PluginResult:
        raise RuntimeError("kaboom")


class StubPlugin(Plugin):
    name = "stub"
    binary = "python"

    async def run(self, ctx: PluginContext) -> PluginResult:
        return PluginResult(
            assets=[AssetData(ip="10.1.1.1", services=[ServiceData(port=22, name="ssh")])],
            findings=[FindingData(title="stub finding", severity="high", source_tool="stub")],
        )


def _new_job() -> int:
    init_db()
    with get_session() as s:
        project = Project(name="tests")
        s.add(project)
        s.commit()
        s.refresh(project)
        job = ScanJob(project_id=project.id, target="127.0.0.1", scan_mode="custom",
                      profile="standard", modules="boom,stub", scope_confirmed=True,
                      status="queued")
        s.add(job)
        s.commit()
        s.refresh(job)
        return job.id


class TargetValidationTest(unittest.TestCase):
    def test_accepts_what_the_prd_promises(self):
        self.assertEqual(normalize_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(normalize_target("10.10.5.7/24"), "10.10.5.0/24")
        self.assertEqual(normalize_target("example.com"), "example.com")
        self.assertEqual(normalize_target("https://10.0.0.5:8443/app"), "10.0.0.5")
        self.assertEqual(normalize_target("::1"), "::1")

    def test_refuses_option_injection_and_junk(self):
        for bad in ("--script=/tmp/x", "-iL /etc/passwd", "1.2.3.4 5.6.7.8",
                    "", "   ", "9.9.9.9/999", "ftp://x.com", "bad_host!"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_target(bad)

    def test_refuses_oversized_ranges(self):
        with self.assertRaises(ValueError):
            normalize_target("10.0.0.0/8")


class ScopeAllowlistTest(unittest.TestCase):
    def test_empty_allowlist_allows_everything(self):
        self.assertEqual(parse_allowlist(""), [])
        self.assertEqual(parse_allowlist(None), [])
        enforce_scope("8.8.8.8", [])          # no raise

    def test_parse_splits_commas_and_newlines(self):
        self.assertEqual(
            parse_allowlist("10.0.0.0/8, example.com\n 192.168.1.0/24 "),
            ["10.0.0.0/8", "example.com", "192.168.1.0/24"],
        )

    def test_ip_must_sit_inside_an_allowed_cidr(self):
        allow = ["10.0.0.0/8", "192.168.1.0/24"]
        enforce_scope("10.1.2.3", allow)              # in range
        enforce_scope("10.1.2.0/24", allow)           # subnet of range
        enforce_scope("192.168.1.50", allow)
        for bad in ("8.8.8.8", "192.168.2.1", "10.0.0.0/4"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                enforce_scope(bad, allow)

    def test_hostname_matches_domain_or_subdomain_only(self):
        allow = ["example.com"]
        enforce_scope("example.com", allow)
        enforce_scope("api.example.com", allow)
        for bad in ("evil.com", "notexample.com", "example.com.evil.com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                enforce_scope(bad, allow)

    def test_ip_and_domain_entries_do_not_cross_match(self):
        with self.assertRaises(ValueError):
            enforce_scope("10.0.0.1", ["example.com"])   # ip vs domain entry
        with self.assertRaises(ValueError):
            enforce_scope("example.com", ["10.0.0.0/8"]) # domain vs cidr entry


class NmapParseTest(unittest.TestCase):
    def test_parse_normalises_hosts_and_skips_closed_ports(self):
        workdir = tempfile.mkdtemp()
        path = os.path.join(workdir, "nmap.xml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(NMAP_XML)

        assets = NmapPlugin._parse(
            path, PluginContext(target="127.0.0.1", profile="discovery", workdir=workdir)
        )

        self.assertEqual(len(assets), 1, "down hosts must be dropped")
        asset = assets[0]
        self.assertEqual((asset.ip, asset.hostname, asset.os_guess),
                         ("127.0.0.1", "localhost", "Linux 5.0"))
        self.assertEqual([s.port for s in asset.services], [8080])
        self.assertEqual(asset.services[0].product, "SimpleHTTP")


NMAP_SCRIPT_XML = """<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="21"><state state="open"/>
  <service name="ftp" product="vsftpd" version="3.0.3"/>
  <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="22"><state state="open"/>
  <service name="ssh" product="OpenSSH" version="8.2p1" ostype="Linux">
    <cpe>cpe:/o:linux:linux_kernel</cpe></service>
  <script id="ssh-hostkey" output="2048 aa:bb:cc"/></port>
</ports></host>
</nmaprun>"""


class NmapDepthTest(unittest.TestCase):
    def _write(self, xml):
        wd = tempfile.mkdtemp()
        p = os.path.join(wd, "n.xml")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(xml)
        return p

    def test_os_guess_falls_back_to_os_cpe(self):
        path = self._write(NMAP_SCRIPT_XML)
        assets = NmapPlugin._parse(
            path, PluginContext(target="x", profile="standard", workdir="."))
        self.assertEqual(assets[0].os_guess, "Linux")   # from cpe:/o:linux, no -O

    def test_nse_output_becomes_findings_with_severity(self):
        path = self._write(NMAP_SCRIPT_XML)
        fs = NmapPlugin._findings(path)
        by = {f.title.split(" on ")[0]: f for f in fs}
        self.assertEqual(by["ftp-anon"].severity, "high")
        self.assertEqual(by["ssh-hostkey"].severity, "info")
        self.assertTrue(all(f.source_tool == "nmap" and f.asset_ip == "10.0.0.9"
                            for f in fs))


class TestsslNoiseTest(unittest.TestCase):
    def test_cipher_noise_is_recognised_and_real_findings_are_not(self):
        from app.plugins.testssl_plugin import _is_noise
        for noisy in ("cipher-tls1_2_xc028", "cipherlist_LOW", "FS_KEMs",
                      "engine_problem", "QUIC"):
            self.assertTrue(_is_noise(noisy), noisy)
        for keep in ("heartbleed", "BREACH", "cert_expiration", "scanProblem"):
            self.assertFalse(_is_noise(keep), keep)


class EngagementSearchTest(unittest.TestCase):
    def test_search_merges_hosts_across_scans_and_aliases_smb(self):
        from app.main import search_assets
        init_db()
        with get_session() as s:
            p = Project(name="eng"); s.add(p); s.commit(); s.refresh(p)
            pid = p.id                       # capture before the session closes
            jobs = []
            for _ in range(2):
                j = ScanJob(project_id=p.id, target="10.0.0.0/24", scan_mode="full",
                            profile="standard", scope_confirmed=True, status="completed")
                s.add(j); s.commit(); s.refresh(j); jobs.append(j)
            # same host (10.0.0.5) exposes SMB in both scans -> must merge to one.
            for j in jobs:
                a = Asset(scan_job_id=j.id, ip="10.0.0.5"); s.add(a); s.commit(); s.refresh(a)
                s.add(Service(asset_id=a.id, port=445, name="microsoft-ds"))
            # a web host that must NOT match an SMB search.
            a2 = Asset(scan_job_id=jobs[0].id, ip="10.0.0.6"); s.add(a2); s.commit(); s.refresh(a2)
            s.add(Service(asset_id=a2.id, port=80, name="http"))
            s.commit()

        smb = search_assets(service="smb", project_id=None)
        hosts = {h["ip"] for h in smb}
        self.assertIn("10.0.0.5", hosts)
        self.assertNotIn("10.0.0.6", hosts)
        row = next(h for h in smb if h["ip"] == "10.0.0.5")
        self.assertEqual(len(row["scan_ids"]), 2, "same host in 2 scans merges, keeps both ids")
        self.assertEqual([v["port"] for v in row["services"]], [445])

        # project_id filter must not 500 (select(ScanJob.id) yields scalar ids).
        scoped = search_assets(service="", project_id=pid)
        self.assertEqual({h["ip"] for h in scoped}, {"10.0.0.5", "10.0.0.6"})
        self.assertEqual(search_assets(service="", project_id=999999), [])


class PipelineTest(unittest.TestCase):
    def _run(self, plugins, job_id=None):
        job_id = job_id or _new_job()
        original = registry.select
        registry.select = lambda mode, profile, modules: plugins
        try:
            asyncio.run(jobs._run_job(job_id))
        finally:
            registry.select = original
        return job_id

    def test_a_failing_tool_does_not_fail_the_job(self):
        job_id = self._run([BoomPlugin(), StubPlugin()])
        with get_session() as s:
            job = s.get(ScanJob, job_id)
            self.assertEqual(job.status, "completed")
            self.assertIn("boom: step failed: kaboom", job.log)
            self.assertIn("--- running stub ---", job.log)

    def test_results_are_persisted_and_deduped(self):
        job_id = self._run([StubPlugin(), StubPlugin()])
        with get_session() as s:
            assets = s.exec(select(Asset).where(Asset.scan_job_id == job_id)).all()
            asset_ids = [a.id for a in assets]
            services = s.exec(select(Service).where(Service.asset_id.in_(asset_ids))).all()
            findings = s.exec(select(Finding).where(Finding.scan_job_id == job_id)).all()

        self.assertEqual([a.ip for a in assets], ["10.1.1.1"])
        self.assertEqual(len(services), 1, "same port+protocol must not duplicate")
        self.assertTrue(findings)

    def test_workdir_is_removed(self):
        job_id = _new_job()
        seen = {}

        class SpyPlugin(Plugin):
            name = "spy"
            binary = "python"

            async def run(self, ctx):
                seen["workdir"] = ctx.workdir
                return PluginResult()

        self._run([SpyPlugin()], job_id)
        self.assertTrue(seen["workdir"])
        self.assertFalse(os.path.exists(seen["workdir"]))

    def test_exec_timeout_is_reported(self):
        rc, _out, err = asyncio.run(
            StubPlugin()._exec(sys.executable, "-c", "import time; time.sleep(10)", timeout=1)
        )
        self.assertEqual(rc, 124)
        self.assertIn("timed out", err)


class Wafw00fTest(unittest.TestCase):
    def test_host_of_strips_scheme_port_and_brackets(self):
        from app.plugins.web import host_of
        self.assertEqual(host_of("https://10.0.0.5:8443/app"), "10.0.0.5")
        self.assertEqual(host_of("http://[::1]:80"), "::1")
        self.assertEqual(host_of("http://host.example"), "host.example")

    def test_parse_keeps_detected_wafs_and_drops_none(self):
        from app.plugins.wafw00f_plugin import Wafw00fPlugin
        wd = tempfile.mkdtemp()
        ctx = PluginContext(
            target="10.0.0.5", profile="standard", workdir=wd,
            assets=[AssetData(ip="10.0.0.5",
                              services=[ServiceData(port=443, name="https")])],
        )
        out_path = os.path.join(wd, "wafw00f.json")

        async def fake_exec(*cmd, timeout=600):
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump([
                    {"url": "https://10.0.0.5:443", "detected": True,
                     "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc."},
                    {"url": "https://10.0.0.5:443", "detected": False,
                     "firewall": "None", "manufacturer": "None"},
                ], fh)
            return 0, "", ""

        plugin = Wafw00fPlugin()
        plugin._exec = fake_exec
        result = asyncio.run(plugin.run(ctx))
        self.assertEqual(len(result.findings), 1)
        f = result.findings[0]
        self.assertIn("Cloudflare", f.title)
        self.assertEqual(f.asset_ip, "10.0.0.5")
        self.assertEqual(f.source_tool, "wafw00f")

    def test_only_runs_when_a_web_port_exists(self):
        from app.plugins.wafw00f_plugin import Wafw00fPlugin
        plugin = Wafw00fPlugin()
        no_web = PluginContext(target="x", profile="standard", workdir=".",
            assets=[AssetData(ip="1.1.1.1",
                              services=[ServiceData(port=22, name="ssh")])])
        web = PluginContext(target="x", profile="standard", workdir=".",
            assets=[AssetData(ip="1.1.1.1",
                              services=[ServiceData(port=80, name="http")])])
        self.assertFalse(plugin.should_run(no_web))
        self.assertTrue(plugin.should_run(web))


class RegistryTest(unittest.TestCase):
    def test_order_is_catalog_order_not_selection_order(self):
        chosen = registry.select("custom", "standard", ["testssl.sh", "nmap"])
        self.assertEqual([p.name for p in chosen], ["nmap", "testssl.sh"])

    def test_unknown_modules_are_ignored(self):
        self.assertEqual(registry.select("custom", "standard", ["nope"]), [])

    def test_full_profile_discovery_is_discovery_plugins_plus_nmap(self):
        self.assertEqual([p.name for p in registry.select("full", "discovery", [])],
                         ["subfinder", "dnsx", "naabu", "nmap"])

    def test_standard_pipeline_runs_web_plugins_after_nmap(self):
        names = [p.name for p in registry.select("full", "standard", [])]
        self.assertEqual(names, ["subfinder", "dnsx", "naabu", "nmap", "httpx",
                                 "wafw00f", "tlsx", "testssl.sh", "katana", "nuclei"])


class NucleiTest(unittest.TestCase):
    def _ctx(self, services=None, ip="10.0.0.5"):
        if services is None:
            services = [ServiceData(port=80, name="http")]
        return PluginContext(target=ip, profile="standard",
                             workdir=tempfile.mkdtemp(),
                             assets=[AssetData(ip=ip, services=services)])

    def _patch_env(self, **env):
        keys = ("RECON_NUCLEI_OAST", "RECON_NUCLEI_TEMPLATES")
        old = {k: os.environ.get(k) for k in keys}
        for k in keys:
            os.environ.pop(k, None)
        os.environ.update(env)

        def restore():
            for k in keys:
                if old[k] is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old[k]
        self.addCleanup(restore)

    def test_runs_with_web_or_network_services(self):
        from app.plugins.nuclei_plugin import NucleiPlugin
        plugin = NucleiPlugin()
        self.assertTrue(plugin.should_run(self._ctx()))
        self.assertTrue(plugin.should_run(self._ctx([ServiceData(port=445, name="microsoft-ds")])))
        empty = PluginContext(target="10.0.0.5", profile="standard", workdir=tempfile.mkdtemp())
        self.assertFalse(plugin.should_run(empty))

    def test_web_pass_flags_and_parse(self):
        from app.plugins.nuclei_plugin import NucleiPlugin
        self._patch_env()
        plugin = NucleiPlugin()
        cmds = []

        async def fake_exec(*cmd, timeout=900):
            cmds.append(list(cmd))
            return 0, "\n".join([
                json.dumps({"template-id": "CVE-2021-41773",
                            "info": {"name": "Apache 2.4.49 Path Traversal",
                                     "severity": "high",
                                     "description": "Path traversal in Apache httpd",
                                     "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
                                     "classification": {"cve-id": ["CVE-2021-41773"]}},
                            "host": "http://10.0.0.5:80",
                            "matched-at": "http://10.0.0.5:80/icons/.%2e/etc/passwd",
                            "extracted-results": ["root:x:0:0"]}),
                json.dumps({"template-id": "CVE-2021-41773",
                            "info": {"name": "Apache 2.4.49 Path Traversal", "severity": "high"},
                            "matched-at": "http://10.0.0.5:80/icons/.%2e/etc/passwd"}),
                json.dumps({"template-id": "exposed-panel",
                            "info": {"name": "Admin panel", "severity": "medium"},
                            "matched-at": "http://10.0.0.5:80/admin"}),
                json.dumps({"template-id": "weird",
                            "info": {"name": "Weird severity", "severity": "unknown"},
                            "matched-at": "http://10.0.0.5:80/x"}),
                "garbage",
            ]), ""

        plugin._exec = fake_exec
        logs = []
        ctx = self._ctx()
        ctx.log = logs.append
        result = asyncio.run(plugin.run(ctx))

        self.assertEqual(len(cmds), 1)      # port 80 is web: no network pass
        cmd = cmds[0]
        self.assertIn("-ni", cmd)
        self.assertIn("-j", cmd)
        self.assertIn("-duc", cmd)
        etags = cmd[cmd.index("-etags") + 1]
        self.assertIn("dos", etags)
        self.assertIn("fuzz", etags)
        sev = cmd[cmd.index("-severity") + 1]
        self.assertNotIn("info", sev)
        self.assertIn("critical", sev)

        self.assertEqual(len(result.findings), 3)     # duplicate match collapsed
        first, panel, weird = result.findings
        self.assertEqual((first.severity, first.source_tool, first.asset_ip),
                         ("high", "nuclei", "10.0.0.5"))
        self.assertIn("Apache 2.4.49 Path Traversal", first.title)
        self.assertIn("CVE-2021-41773", first.title)
        self.assertIn("cve=CVE-2021-41773", first.detail)
        self.assertIn("matched=http://10.0.0.5:80/icons", first.detail)
        self.assertIn("extracted=root:x:0:0", first.detail)
        self.assertEqual(panel.severity, "medium")
        self.assertEqual(weird.severity, "info")      # unknown severity clamped
        self.assertTrue(any("1 high" in ln and "1 medium" in ln for ln in logs))

    def test_oast_opt_in_omits_ni(self):
        from app.plugins.nuclei_plugin import NucleiPlugin
        self._patch_env(RECON_NUCLEI_OAST="1")
        plugin = NucleiPlugin()
        cmds = []

        async def fake_exec(*cmd, timeout=900):
            cmds.append(list(cmd))
            return 0, "", ""

        plugin._exec = fake_exec
        logs = []
        ctx = self._ctx()
        ctx.log = logs.append
        asyncio.run(plugin.run(ctx))
        self.assertNotIn("-ni", cmds[0])
        self.assertTrue(any("interactsh enabled" in ln for ln in logs))

    def test_custom_templates_run_in_their_own_pass(self):
        from app.plugins.nuclei_plugin import NucleiPlugin
        self._patch_env(RECON_NUCLEI_TEMPLATES=os.pathsep.join(["/tmp/tpl-a", "/tmp/tpl-b"]))
        plugin = NucleiPlugin()
        cmds = []

        async def fake_exec(*cmd, timeout=900):
            cmds.append(list(cmd))
            if "-t" in cmd:
                return 0, json.dumps({
                    "template-id": "custom-check",
                    "info": {"name": "Custom check", "severity": "high"},
                    "matched-at": "http://10.0.0.5:80/custom"}), ""
            return 0, "", ""

        plugin._exec = fake_exec
        result = asyncio.run(plugin.run(self._ctx()))
        self.assertEqual(len(cmds), 2)
        self.assertNotIn("-t", cmds[0])            # default pass untouched
        t_values = [cmds[1][i + 1] for i, part in enumerate(cmds[1]) if part == "-t"]
        self.assertEqual(t_values, ["/tmp/tpl-a", "/tmp/tpl-b"])
        self.assertEqual([f.title for f in result.findings], ["Custom check [custom-check]"])


    def test_network_pass_runs_for_non_web_services(self):
        import app.plugins.nuclei_plugin as nu
        self._patch_env()
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "network"))
        old_dir = nu.DEFAULT_TEMPLATES_DIR
        nu.DEFAULT_TEMPLATES_DIR = root
        self.addCleanup(setattr, nu, "DEFAULT_TEMPLATES_DIR", old_dir)
        plugin = nu.NucleiPlugin()
        cmds, lists = [], []

        async def fake_exec(*cmd, timeout=900):
            cmds.append(list(cmd))
            list_path = cmd[cmd.index("-l") + 1]
            with open(list_path, encoding="utf-8") as fh:
                lists.append(fh.read().split())
            if "-t" in cmd:
                return 0, json.dumps({
                    "template-id": "CVE-2001-1473",
                    "info": {"name": "SSH daemon overflow", "severity": "high",
                             "classification": {"cve-id": ["CVE-2001-1473"]}},
                    "matched-at": "10.0.0.5:22"}), ""
            return 0, json.dumps({
                "template-id": "exposed-panel",
                "info": {"name": "Admin panel", "severity": "medium"},
                "matched-at": "http://10.0.0.5:80/admin"}), ""

        plugin._exec = fake_exec
        ctx = self._ctx([ServiceData(port=80, name="http"),
                         ServiceData(port=22, name="ssh"),
                         ServiceData(port=445, name="microsoft-ds"),
                         ServiceData(port=53, name="domain", protocol="udp")])
        result = asyncio.run(plugin.run(ctx))

        self.assertEqual(len(cmds), 2)
        self.assertEqual(lists[0], ["http://10.0.0.5:80"])
        self.assertEqual(lists[1], ["10.0.0.5:22", "10.0.0.5:445"])
        net_cmd = cmds[1]
        self.assertEqual(net_cmd[net_cmd.index("-t") + 1], os.path.join(root, "network"))
        self.assertEqual(len(result.findings), 2)
        by_title = {f.title: f for f in result.findings}
        ssh = by_title["SSH daemon overflow [CVE-2001-1473]"]
        self.assertEqual((ssh.severity, ssh.asset_ip), ("high", "10.0.0.5"))
        self.assertIn("cve=CVE-2001-1473", ssh.detail)

    def test_caps_findings(self):
        import app.plugins.nuclei_plugin as nu
        self._patch_env()
        old = nu.MAX_FINDINGS
        nu.MAX_FINDINGS = 1
        try:
            plugin = nu.NucleiPlugin()

            async def fake_exec(*cmd, timeout=900):
                return 0, "\n".join(
                    json.dumps({"template-id": f"t{i}",
                                "info": {"name": f"T{i}", "severity": "low"},
                                "matched-at": f"http://10.0.0.5:80/{i}"})
                    for i in range(4)), ""

            plugin._exec = fake_exec
            result = asyncio.run(plugin.run(self._ctx()))
        finally:
            nu.MAX_FINDINGS = old
        self.assertEqual(len(result.findings), 2)     # 1 kept + truncation note
        self.assertIn("truncated", result.findings[-1].title.lower())

    def test_missing_templates_logs_install_hint(self):
        from app.plugins.nuclei_plugin import NucleiPlugin
        self._patch_env()
        plugin = NucleiPlugin()
        called = {}

        async def fake_exec(*cmd, timeout=900):
            called["ran"] = True
            return 1, "", "[FTL] Could not run nuclei: no templates provided for scan\n"

        plugin._exec = fake_exec
        logs = []
        ctx = self._ctx()
        ctx.log = logs.append
        result = asyncio.run(plugin.run(ctx))
        self.assertTrue(called.get("ran"))
        self.assertEqual(result.findings, [])
        self.assertTrue(any("update-templates" in ln for ln in logs))


class ScanGateTest(unittest.TestCase):
    """The gates live in create_scan, not only in the UI."""

    def _post(self, **payload):
        from fastapi import HTTPException

        from app.main import ScanIn, create_scan

        body = ScanIn(**{"scope_confirmed": True, **payload})
        try:
            return create_scan(body), None
        except HTTPException as exc:
            return None, exc

    def test_scope_confirmation_is_required(self):
        _created, err = self._post(target="127.0.0.1", scope_confirmed=False)
        self.assertEqual(err.status_code, 400)

    def test_bad_requests_are_rejected(self):
        for payload in (
            {"target": "--script=/tmp/x", "scan_mode": "custom", "modules": ["nmap"]},
            {"target": "127.0.0.1", "scan_mode": "bogus"},
            {"target": "127.0.0.1", "profile": "bogus"},
            {"target": "127.0.0.1", "scan_mode": "custom", "modules": []},
            {"target": "127.0.0.1", "scan_mode": "custom", "modules": ["evil"]},
        ):
            with self.subTest(payload=payload):
                _created, err = self._post(**payload)
                self.assertEqual(err.status_code, 400)

    def test_extended_profile_needs_active_checks_ack(self):
        _created, err = self._post(target="127.0.0.1", profile="extended")
        self.assertEqual(err.status_code, 400)

        created, err = self._post(target="127.0.0.1", profile="extended",
                                  aggressive_ack=True)
        self.assertIsNone(err)
        self.assertTrue(created["id"])

    def test_custom_scan_cannot_reach_active_checks(self):
        # The profile radios are hidden for custom scans, so a stale "extended"
        # value must not hand `nmap -sC` to a scan nobody acknowledged.
        created, err = self._post(target="127.0.0.1", scan_mode="custom",
                                  profile="extended", modules=["nmap"])
        self.assertIsNone(err)
        with get_session() as s:
            self.assertEqual(s.get(ScanJob, created["id"]).profile, "standard")
class WebTlsHeuristicTest(unittest.TestCase):
    def test_web_endpoints_dedupes_and_brackets_ipv6(self):
        from app.plugins.web import web_endpoints
        ctx = PluginContext(target="x", profile="standard", workdir=".", assets=[
            AssetData(ip="10.0.0.5", services=[ServiceData(port=80, name="http")]),
            AssetData(ip="10.0.0.5", services=[
                ServiceData(port=80, name="http"),
                ServiceData(port=8443, name="https")]),
            AssetData(ip="::1", services=[ServiceData(port=80, name="http")]),
        ])
        self.assertEqual(web_endpoints(ctx), [
            "http://10.0.0.5:80", "https://10.0.0.5:8443", "http://[::1]:80"])

    def test_tls_targets_dedupes(self):
        from app.plugins.tls import tls_targets
        ctx = PluginContext(target="x", profile="standard", workdir=".", assets=[
            AssetData(ip="10.0.0.5", services=[ServiceData(port=443, name="https")]),
            AssetData(ip="10.0.0.5", services=[
                ServiceData(port=443, name="https"),
                ServiceData(port=22, name="ssh")]),
        ])
        self.assertEqual(tls_targets(ctx), [("10.0.0.5", 443)])


class SubfinderTest(unittest.TestCase):
    def _ctx(self, target="example.com"):
        return PluginContext(target=target, profile="standard", workdir=tempfile.mkdtemp())

    def test_runs_only_for_domain_targets(self):
        from app.plugins.subfinder_plugin import SubfinderPlugin
        plugin = SubfinderPlugin()
        self.assertTrue(plugin.should_run(self._ctx("example.com")))
        for target in ("127.0.0.1", "10.0.0.0/24", "localhost"):
            self.assertFalse(plugin.should_run(self._ctx(target)), target)

    def test_parse_feeds_hostnames_and_findings(self):
        from app.plugins.subfinder_plugin import SubfinderPlugin
        plugin = SubfinderPlugin()

        async def fake_exec(*cmd, timeout=240):
            return 0, "\n".join([
                json.dumps({"host": "www.example.com", "source": "crtsh"}),
                json.dumps({"host": "WWW.example.com", "source": "other"}),
                json.dumps({"host": "dev.example.com", "source": "anubis"}),
                "not json",
            ]), ""

        plugin._exec = fake_exec
        result = asyncio.run(plugin.run(self._ctx()))
        self.assertEqual(result.hostnames, ["www.example.com", "dev.example.com"])
        titles = [f.title for f in result.findings]
        self.assertIn("Subdomain: www.example.com", titles)
        self.assertIn("Subdomain: dev.example.com", titles)
        self.assertTrue(all(f.source_tool == "subfinder" and f.severity == "info"
                            for f in result.findings))

    def test_caps_hostnames_and_notes_truncation(self):
        import app.plugins.subfinder_plugin as sf
        old = sf.MAX_HOSTNAMES
        sf.MAX_HOSTNAMES = 2
        try:
            plugin = sf.SubfinderPlugin()

            async def fake_exec(*cmd, timeout=240):
                return 0, "\n".join(json.dumps({"host": f"h{i}.example.com"})
                                     for i in range(5)), ""

            plugin._exec = fake_exec
            result = asyncio.run(plugin.run(self._ctx()))
        finally:
            sf.MAX_HOSTNAMES = old
        self.assertEqual(len(result.hostnames), 2)
        self.assertEqual(len(result.findings), 3)     # 2 subdomains + truncation note
        self.assertIn("truncated", result.findings[-1].title.lower())


class DnsxTest(unittest.TestCase):
    def test_runs_on_target_or_channel_hostnames(self):
        from app.plugins.dnsx_plugin import DnsxPlugin
        plugin = DnsxPlugin()
        ip_only = PluginContext(target="10.0.0.5", profile="standard", workdir=".")
        with_names = PluginContext(target="10.0.0.5", profile="standard", workdir=".",
                                   hostnames=["a.example.com"])
        domain = PluginContext(target="example.com", profile="standard", workdir=".")
        self.assertFalse(plugin.should_run(ip_only))
        self.assertTrue(plugin.should_run(with_names))
        self.assertTrue(plugin.should_run(domain))

    def test_parse_makes_assets_for_resolved_names(self):
        from app.plugins.dnsx_plugin import DnsxPlugin
        plugin = DnsxPlugin()
        seen = {}

        async def fake_exec(*cmd, timeout=300):
            list_path = cmd[cmd.index("-l") + 1]
            with open(list_path, encoding="utf-8") as fh:
                seen["hosts"] = fh.read().split()
            return 0, "\n".join([
                json.dumps({"host": "www.example.com", "a": ["10.0.0.5", "10.0.0.6"],
                            "cname": ["edge.example.net"]}),
                json.dumps({"host": "v6.example.com", "aaaa": ["2001:db8::1"]}),
                json.dumps({"host": "dead.example.com", "a": []}),
            ]), ""

        plugin._exec = fake_exec
        ctx = PluginContext(target="example.com", profile="standard",
                            workdir=tempfile.mkdtemp(),
                            hostnames=["www.example.com", "v6.example.com"])
        result = asyncio.run(plugin.run(ctx))
        self.assertEqual(seen["hosts"], ["example.com", "www.example.com", "v6.example.com"])
        self.assertEqual([(a.ip, a.hostname, a.status) for a in result.assets], [
            ("10.0.0.5", "www.example.com", "resolved"),
            ("10.0.0.6", "www.example.com", "resolved"),
            ("2001:db8::1", "v6.example.com", "resolved"),
        ])
        by_title = {f.title: f for f in result.findings}
        self.assertIn("Host resolves: www.example.com", by_title)
        self.assertIn("cname=edge.example.net", by_title["Host resolves: www.example.com"].detail)
        self.assertEqual(by_title["Host resolves: www.example.com"].asset_ip, "10.0.0.5")
        self.assertEqual(len(result.findings), 2)     # dead name is not a finding


class NaabuTest(unittest.TestCase):
    def test_parse_groups_ports_by_host(self):
        from app.plugins.naabu_plugin import NaabuPlugin
        plugin = NaabuPlugin()
        cmds = {}

        async def fake_exec(*cmd, timeout=3600):
            cmds["cmd"] = cmd
            return 0, "\n".join([
                json.dumps({"ip": "10.0.0.5", "port": 80, "protocol": "tcp"}),
                json.dumps({"ip": "10.0.0.5", "port": 443, "protocol": "tcp"}),
                json.dumps({"ip": "10.0.0.5", "port": 80, "protocol": "tcp"}),
                json.dumps({"ip": "10.0.0.6", "port": 22, "protocol": "tcp"}),
                "garbage",
            ]), ""

        plugin._exec = fake_exec
        ctx = PluginContext(target="10.0.0.0/24", profile="discovery",
                            workdir=tempfile.mkdtemp())
        result = asyncio.run(plugin.run(ctx))
        self.assertEqual([(a.ip, [s.port for s in a.services]) for a in result.assets],
                         [("10.0.0.5", [80, 443]), ("10.0.0.6", [22])])
        cmd = cmds["cmd"]
        self.assertEqual(cmd[cmd.index("-s") + 1], "connect")
        self.assertEqual(cmd[cmd.index("-top-ports") + 1], "100")
        self.assertEqual(cmd[cmd.index("-host") + 1], "10.0.0.0/24")
        self.assertIn("-Pn", cmd)


class TlsxTest(unittest.TestCase):
    def test_only_runs_with_a_tls_service(self):
        from app.plugins.tlsx_plugin import TlsxPlugin
        plugin = TlsxPlugin()
        ssh = PluginContext(target="x", profile="standard", workdir=".", assets=[
            AssetData(ip="10.0.0.5", services=[ServiceData(port=22, name="ssh")])])
        tls = PluginContext(target="x", profile="standard", workdir=".", assets=[
            AssetData(ip="10.0.0.5", services=[ServiceData(port=8443)])])
        self.assertFalse(plugin.should_run(ssh))
        self.assertTrue(plugin.should_run(tls))

    def test_cert_severity_by_expiry(self):
        from datetime import datetime, timedelta, timezone
        from app.plugins.tlsx_plugin import cert_severity
        now = datetime.now(timezone.utc)
        fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(cert_severity(fmt(now - timedelta(days=1))), ("medium", "expired"))
        self.assertEqual(cert_severity(fmt(now + timedelta(days=5))), ("low", "expires soon"))
        self.assertEqual(cert_severity(fmt(now + timedelta(days=365))), ("info", ""))
        self.assertEqual(cert_severity(""), ("info", ""))

    def test_parse_maps_certificate_to_finding(self):
        from datetime import datetime, timedelta, timezone
        from app.plugins.tlsx_plugin import TlsxPlugin
        plugin = TlsxPlugin()
        now = datetime.now(timezone.utc)
        future = (now + timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

        async def fake_exec(*cmd, timeout=300):
            return 0, "\n".join([
                json.dumps({"host": "10.0.0.5", "ip": "10.0.0.5", "port": "443",
                            "probe_status": True, "tls_version": "tls13",
                            "cipher": "TLS_AES_256_GCM_SHA384", "self_signed": False,
                            "subject_cn": "web.example.com",
                            "subject_an": ["web.example.com", "alt.example.com"],
                            "issuer_cn": "Example CA", "not_after": future}),
                json.dumps({"host": "10.0.0.6", "ip": "10.0.0.6", "port": "8443",
                            "probe_status": True, "subject_cn": "old.example.com",
                            "not_after": past}),
                json.dumps({"host": "10.0.0.7", "ip": "10.0.0.7", "port": "443",
                            "probe_status": False}),
            ]), ""

        plugin._exec = fake_exec
        ctx = PluginContext(target="10.0.0.5", profile="standard",
                            workdir=tempfile.mkdtemp(), assets=[
                                AssetData(ip="10.0.0.5", services=[ServiceData(port=443)])])
        result = asyncio.run(plugin.run(ctx))
        self.assertEqual(len(result.findings), 2)
        good, expired = result.findings
        self.assertEqual((good.source_tool, good.asset_ip, good.severity),
                         ("tlsx", "10.0.0.5", "info"))
        self.assertIn("web.example.com", good.title)
        self.assertIn("alt.example.com", good.detail)
        self.assertEqual(expired.severity, "medium")
        self.assertIn("expired", expired.title)


class KatanaTest(unittest.TestCase):
    def test_only_runs_with_a_web_endpoint(self):
        from app.plugins.katana_plugin import KatanaPlugin
        plugin = KatanaPlugin()
        ssh = PluginContext(target="x", profile="standard", workdir=".", assets=[
            AssetData(ip="10.0.0.5", services=[ServiceData(port=22, name="ssh")])])
        web = PluginContext(target="x", profile="standard", workdir=".", assets=[
            AssetData(ip="10.0.0.5", services=[ServiceData(port=80, name="http")])])
        self.assertFalse(plugin.should_run(ssh))
        self.assertTrue(plugin.should_run(web))

    def test_parse_makes_one_finding_per_endpoint(self):
        from app.plugins.katana_plugin import KatanaPlugin
        plugin = KatanaPlugin()

        seen = {}

        async def fake_exec(*cmd, timeout=180):
            seen["cmd"] = list(cmd)
            return 0, "\n".join([
                json.dumps({"request": {"method": "GET", "endpoint": "http://10.0.0.5:80/"},
                            "response": {"status_code": 200}}),
                json.dumps({"request": {"method": "GET",
                                        "endpoint": "http://10.0.0.5:80/admin",
                                        "source": "http://10.0.0.5:80/"},
                            "response": {"status_code": 302}}),
                json.dumps({"request": {"method": "GET",
                                        "endpoint": "http://10.0.0.5:80/admin",
                                        "source": "http://10.0.0.5:80/"},
                            "response": {"status_code": 302}}),
                "garbage",
            ]), ""

        plugin._exec = fake_exec
        ctx = PluginContext(target="10.0.0.5", profile="standard",
                            workdir=tempfile.mkdtemp(), assets=[
                                AssetData(ip="10.0.0.5", services=[ServiceData(port=80, name="http")])])
        result = asyncio.run(plugin.run(ctx))
        self.assertIn("-j", seen["cmd"])
        self.assertNotIn("-json", seen["cmd"])
        self.assertEqual(len(result.findings), 2)
        admin = next(f for f in result.findings if f.title.endswith("/admin"))
        self.assertEqual((admin.asset_ip, admin.source_tool), ("10.0.0.5", "katana"))
        self.assertIn("status=302", admin.detail)

    def test_caps_endpoints(self):
        import app.plugins.katana_plugin as kt
        old = kt.MAX_FINDINGS
        kt.MAX_FINDINGS = 1
        try:
            plugin = kt.KatanaPlugin()

            async def fake_exec(*cmd, timeout=180):
                return 0, "\n".join(
                    json.dumps({"request": {"method": "GET",
                                            "endpoint": f"http://10.0.0.5:80/{i}"},
                                "response": {"status_code": 200}}) for i in range(4)), ""

            plugin._exec = fake_exec
            ctx = PluginContext(target="10.0.0.5", profile="standard",
                                workdir=tempfile.mkdtemp(), assets=[
                                    AssetData(ip="10.0.0.5",
                                              services=[ServiceData(port=80, name="http")])])
            result = asyncio.run(plugin.run(ctx))
        finally:
            kt.MAX_FINDINGS = old
        self.assertEqual(len(result.findings), 2)     # 1 kept + truncation note
        self.assertIn("truncated", result.findings[-1].title.lower())


class NmapTargetsTest(unittest.TestCase):
    def _ctx(self, target, assets=()):
        return PluginContext(target=target, profile="standard", workdir=".",
                             assets=list(assets))

    def test_single_target_without_prior_results(self):
        self.assertEqual(NmapPlugin._targets(self._ctx("10.0.0.5")), ["10.0.0.5"])
        self.assertEqual(NmapPlugin._targets(self._ctx("10.0.0.0/24")), ["10.0.0.0/24"])

    def test_cidr_uses_naabu_live_hosts(self):
        assets = [AssetData(ip="10.0.0.5"), AssetData(ip="10.0.0.9")]
        self.assertEqual(NmapPlugin._targets(self._ctx("10.0.0.0/24", assets)),
                         ["10.0.0.5", "10.0.0.9"])

    def test_hostname_target_adds_resolved_ips(self):
        assets = [AssetData(ip="10.0.0.5", hostname="www.example.com", status="resolved"),
                  AssetData(ip="93.184.216.34", hostname="example.com", status="resolved")]
        # the asset for the target hostname itself is skipped (nmap scans the name)
        self.assertEqual(NmapPlugin._targets(self._ctx("example.com", assets)),
                         ["example.com", "10.0.0.5"])

    def test_out_of_scope_discovered_host_is_skipped(self):
        old = os.environ.get("RECON_SCOPE")
        os.environ["RECON_SCOPE"] = "example.com,10.0.0.0/24"
        try:
            assets = [AssetData(ip="10.0.0.5", hostname="www.example.com"),
                      AssetData(ip="93.184.216.34", hostname="other.example.org"),
                      AssetData(ip="10.0.0.7")]
            self.assertEqual(NmapPlugin._targets(self._ctx("example.com", assets)),
                             ["example.com", "10.0.0.5", "10.0.0.7"])
        finally:
            if old is None:
                os.environ.pop("RECON_SCOPE", None)
            else:
                os.environ["RECON_SCOPE"] = old

    def test_target_spec_uses_list_file_for_many_targets(self):
        wd = tempfile.mkdtemp()
        self.assertEqual(NmapPlugin._target_spec(["10.0.0.5"], wd), ["10.0.0.5"])
        spec = NmapPlugin._target_spec(["example.com", "10.0.0.5"], wd)
        self.assertEqual(spec[0], "-iL")
        with open(spec[1], encoding="utf-8") as fh:
            self.assertEqual(fh.read().split(), ["example.com", "10.0.0.5"])


class PipelineChannelTest(unittest.TestCase):
    def _run(self, plugins):
        job_id = _new_job()
        original = registry.select
        registry.select = lambda mode, profile, modules: plugins
        try:
            asyncio.run(jobs._run_job(job_id))
        finally:
            registry.select = original
        return job_id

    def test_hostnames_channel_feeds_the_next_plugin(self):
        seen = {}

        class Producer(Plugin):
            name = "producer"
            binary = "python"

            async def run(self, ctx):
                return PluginResult(hostnames=["www.example.com", "dev.example.com"])

        class Consumer(Plugin):
            name = "consumer"
            binary = "python"

            async def run(self, ctx):
                seen["hostnames"] = list(ctx.hostnames)
                return PluginResult()

        self._run([Producer(), Consumer()])
        self.assertEqual(seen["hostnames"], ["www.example.com", "dev.example.com"])

    def test_persist_enriches_services_from_a_later_plugin(self):
        class FastPorts(Plugin):
            name = "fast"
            binary = "python"

            async def run(self, ctx):
                return PluginResult(assets=[AssetData(
                    ip="10.9.9.9", status="resolved",
                    services=[ServiceData(port=80)])])

        class DeepPorts(Plugin):
            name = "deep"
            binary = "python"

            async def run(self, ctx):
                return PluginResult(assets=[AssetData(
                    ip="10.9.9.9", services=[ServiceData(
                        port=80, name="http", product="nginx", version="1.25")])])

        job_id = self._run([FastPorts(), DeepPorts()])
        with get_session() as s:
            assets = s.exec(select(Asset).where(Asset.scan_job_id == job_id)).all()
            svcs = s.exec(select(Service).where(Service.asset_id == assets[0].id)).all()
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].status, "up")      # resolved -> up on confirmation
        self.assertEqual(len(svcs), 1)                 # not duplicated
        self.assertEqual((svcs[0].name, svcs[0].product, svcs[0].version),
                         ("http", "nginx", "1.25"))



if __name__ == "__main__":
    unittest.main()
