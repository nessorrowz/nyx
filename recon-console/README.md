# Recon Console

A web console that orchestrates recon/scanning tools into one run: point it at a
target, pick a profile, and it runs a pipeline of tools, normalizes their output
into one schema, and shows assets, services, and findings in a single UI.

**For authorized penetration testing only.** Every scan requires an explicit
in-scope confirmation, enforced server-side.

This is a working **foundation / vertical slice**, not a finished product: the
full architecture is in place (async job queue, plugin system, host-centric DB,
web UI) with a real recon pipeline wired end to end - subfinder and dnsx for
hostnames, naabu then nmap for discovery and service versioning, and httpx,
wafw00f, tlsx, testssl.sh and katana for web/TLS/crawl enrichment, and nuclei
for template-based vulnerability (CVE/misconfig) identification. Extending it is
a matter of adding plugins.

## Run it

```bash
cd recon-console
pip install -r requirements.txt    # fastapi, uvicorn, sqlmodel
# nmap must be on PATH:  apt install nmap   (or:  brew install nmap)
./run.sh                            # or: uvicorn app.main:app --port 8777
```

On Windows use the launchers in `recon-console/`: `.\run.ps1` (PowerShell) or
`run.cmd` (cmd.exe). They create `.venv` on first run and put the tool folders
under `%USERPROFILE%\tools\<tool>` on PATH. Do **not** add `--reload` on Windows:
uvicorn then selects the Selector event loop, where `asyncio.create_subprocess_exec`
raises `NotImplementedError` and every tool step fails.

Open http://127.0.0.1:8777. It binds to loopback by default — keep it there, or
put it behind a VPN/SSH tunnel and real auth before exposing it.

To light up the other modules, put their binaries on PATH: the ProjectDiscovery
single-file Go tools (`httpx`, `subfinder`, `dnsx`, `naabu`, `tlsx`, `katana`,
`nuclei`), `wafw00f`, and `testssl.sh`. The Tool Management screen shows what's
detected; missing tools are skipped gracefully, not errored. nuclei also needs
its template set installed once (`nuclei -update-templates` -> `~/nuclei-templates`).
A tool whose name collides with an unrelated binary (plain `httpx` is also a Python
HTTP client) is verified by its version banner, so it is reported as not installed
rather than silently doing nothing. Set `version_marker` on such a plugin.
Smoke test without the UI: `python selftest.py` runs the real pipeline against
`127.0.0.1` and prints the result (it needs nmap on PATH and exits non-zero if the
pipeline produced nothing).

Unit tests need no tools and no network: `python -m unittest discover -s tests`.

Every scan is validated server-side before it can be queued: the target must be an
IP, a CIDR of /16 or narrower, a hostname, or an http(s) URL (a URL is reduced to
its host), and the extended profile additionally requires `aggressive_ack` because
it runs active nmap scripts (which also attempt OS detection — best-effort, since
that needs raw-socket privilege; nmap retries without it when unprivileged).

**Hard scope allowlist.** Set `RECON_SCOPE` to a comma/newline-separated list of
CIDRs and/or domains and the API rejects any target outside it, deny-by-default,
before a job is ever queued — the strongest guardrail against a fat-fingered
out-of-scope scan. An entry is a CIDR (an IP/CIDR target must sit inside it) or a
domain (a hostname target must equal it or be a subdomain); IP and domain targets
only match entries of their own kind. Unset means the in-scope checkbox alone
applies.

```bash
export RECON_SCOPE="10.0.0.0/8,192.168.0.0/16,corp.example.com"
```

## How it's built

```
app/
  main.py              FastAPI: REST API + serves the UI
  db.py                SQLite via SQLModel
  models.py            Project / ScanJob / Asset / Service / Finding
  jobs.py              async queue + background worker + pipeline
  validation.py        target validation + scope allowlist
  plugins/
    base.py            Plugin contract + common data schema
    registry.py        tool catalog, availability, pipeline selection
    targets.py         scope-filtered discovered hosts (shared by naabu/nmap)
    web.py             shared web-port heuristic + URL host extraction
    tls.py             shared TLS-port heuristic
    subfinder_plugin.py  subdomain enumeration (domain targets)
    dnsx_plugin.py     resolve hostnames -> assets
    naabu_plugin.py    fast port discovery (live-host front-end for nmap)
    nmap_plugin.py     discovery + service/version detection (XML parse)
    httpx_plugin.py    web probe  (runs only on hosts with web ports)
    wafw00f_plugin.py  WAF detection (runs only on hosts with web ports)
    tlsx_plugin.py     TLS certificate harvesting (runs only on TLS services)
    testssl_plugin.py  TLS checks (runs only on TLS services)
    katana_plugin.py   web endpoint crawling (runs only on web endpoints)
    nuclei_plugin.py   template-based vulnerability detection (CVE/misconfig)
static/index.html      the console UI (one file, no build step)
tests/test_core.py     unit tests: no tools, no network
```

### Pipeline and profiles

`registry.PROFILE_PIPELINE` decides what a full assessment runs:

- **discovery** - subfinder -> dnsx -> naabu -> nmap
- **standard** - the above plus httpx -> wafw00f -> tlsx -> testssl.sh -> katana -> nuclei
- **extended** - same list; nmap adds `-sC` and (best-effort) `-O`

Discovery plugins lead and feed forward. subfinder emits unresolved hostnames on
the hostnames channel (domain targets only); dnsx resolves them into assets;
naabu connect-scans the top ports of the target plus any resolved hosts, so
nmap skips dead hosts in a CIDR and only runs its slow `-sV` pass on live ones;
the web/TLS/crawl plugins then dispatch on the services nmap (or naabu) found.
Discovered hosts outside the `RECON_SCOPE` allowlist are never added as targets.

The UI reads the profile lists from `GET /api/tools`, so adding a tool to a
profile needs no UI change. A missing binary is skipped, a failing tool fails
its step only, and every plugin is also selectable individually in Single/Custom
mode.

**nuclei stage.** Runs last, in two passes, and reports template matches with the
template's own severity (info-severity templates are filtered out at the CLI, so
results are CVE/misconfig signal rather than tech fingerprints):

- **web pass** - the default template set against the live web endpoints, with
  `-etags dos,fuzz` so DoS/fuzz templates never run against a target.
- **network pass** - the `network` template subset against discovered non-web TCP
  services (`host:port`), so SMB/RDP/database CVEs are checked too.
- **custom pass** - only when `RECON_NUCLEI_TEMPLATES` is set: those templates in
  their own invocation (never mixed into the default set, which would pull in
  cloud/code/headless templates and make the scan many times slower).

Each unique (template, matched-at) becomes one finding whose detail carries the
matched URL/service, CVE id, description, extracted results and first reference.
The default template set is large (about 7.6k low+ templates): expect several minutes
per web endpoint, more on a loaded machine.
Templates must be installed once with `nuclei -update-templates`; if they are
missing the step logs that hint and returns cleanly.

| Env var                   | Effect |
|---------------------------|--------|
| `RECON_NUCLEI_OAST=1`     | Enable interactsh for OAST templates (default off: no callbacks leave the engagement network). Lab/HTB targets only. |
| `RECON_NUCLEI_TEMPLATES`  | Extra template files/dirs (path list, `;` on Windows, `:` on Unix) run in their own pass against the web endpoints (or the discovered services when there are no web endpoints). |

Each UI screen maps to a table and an endpoint:

| Screen            | Table            | Endpoint                      |
|-------------------|------------------|-------------------------------|
| Scan Center       | ScanJob          | `POST /api/scans`             |
| Scan Jobs         | ScanJob          | `GET /api/scans[/{id}]`       |
| Assets & Services | Asset + Service  | `GET /api/scans/{id}/assets`  |
| Findings          | Finding          | `GET /api/scans/{id}/findings`|
| Tool Management   | (plugin registry)| `GET /api/tools`              |

Assets & Services and Findings each carry a **scan selector** that defaults to
the newest scan holding results (not blindly the newest job), and Assets also has
an **engagement-wide query** — `GET /api/assets?service=smb&port=445` merges every
host across all scans and filters by service/port, with aliases so `smb` matches
nmap's `microsoft-ds`. That is the PRD's headline goal ("which hosts expose SMB
across the engagement?") as a real endpoint.

Enrichment depth pulled from the nmap XML: `os_guess` falls back to the service
`cpe:/o:` / `extrainfo` when privileged `-O` isn't available, and NSE output
(`-sC`, extended profile) becomes findings (`ftp-anon` → high, banners → info).
testssl filters cipher-enumeration noise, maps `FATAL` → high so a broken scan
can't look clean, and reports itself available only when its runtime deps
(`hexdump`, one of `dig`/`host`/`nslookup`) are present — so it's correctly
"not installed" on Windows, where it needs WSL/Linux. nmap runs with `-Pn` so
ICMP-filtered internal hosts aren't skipped.

### Three design decisions that matter

1. **Scans never run inside an HTTP request.** `POST /api/scans` validates,
   inserts a `queued` job, enqueues its id, and returns immediately. A background
   worker (`jobs.start_worker`) drains the queue and runs the pipeline, writing
   status/log/results to the DB as it goes. The UI polls job status. This is the
   whole reason a scanner-with-a-UI is harder than it looks.

2. **One normalized schema.** Every tool, however it formats output, is parsed
   into `AssetData` / `ServiceData` / `FindingData`. That normalization is the
   real work of an orchestrator and the thing that makes "one run, combined
   results" possible.

3. **Conditional dispatch.** Discovery plugins lead and feed forward
   (`ctx.assets` and `ctx.hostnames`); web/TLS/crawl plugins only fire on hosts
   that actually expose those services. The pipeline is a small DAG, not a fixed
   list.

## Add a tool (the extension seam)

Write one class in `app/plugins/`, add it to `registry.PLUGINS`:

```python
class MyToolPlugin(Plugin):
    name = "mytool"
    binary = "mytool"
    description = "what it does"

    def should_run(self, ctx):          # optional: gate on prior findings
        return any(s.port == 445 for a in ctx.assets for s in a.services)

    async def run(self, ctx):
        rc, out, err = await self._exec("mytool", ctx.target)
        # parse out -> return PluginResult(assets=[...], findings=[...])
        return PluginResult(findings=[...])
```

No changes needed to the pipeline, DB, API, or UI. A tool that discovers
hostnames without resolving them can return `PluginResult(hostnames=[...])`;
the next plugin sees them in `ctx.hostnames` (this is how subfinder and dnsx
are split). A tool that only touches files/commands of its own needs nothing
else.

**Scope of discovered hosts.** IPs found by earlier plugins (resolved
subdomains, naabu live hosts) are only probed if they pass the scope allowlist
(or if no allowlist is set); `plugins/targets.py` holds that rule.

## For internal network pentest (your use case)

The two enrichment plugins here are web/TLS-leaning. For AD/internal, add
plugins wrapping the tools that matter inside a perimeter — each is a drop-in:

- **NetExec (`nxc`)** — SMB/LDAP/MSSQL/WinRM/RDP enumeration across many hosts
- **enum4linux-ng** — SMB/share/user enumeration
- **ldapdomaindump** / **windapsearch** — AD/LDAP dumps
- **Greenbone / OpenVAS** — full network vulnerability scanning
- **gowitness / eyewitness** — screenshot internal web UIs at scale

Make credentials a first-class input: the plugin context already carries prior
results; add an optional creds field so you can re-run just the enrichment stage
once you've obtained a foothold.

## Before production

- **Job backend:** swap the in-process `asyncio.Queue` in `jobs.py` for
  Celery/RQ/ARQ + Redis (multiple workers, crash-durable jobs). Plugins and DB
  don't change.
- **Live updates:** the UI now streams the job log over Server-Sent Events
  (`GET /api/scans/{id}/stream`), falling back to 2s polling if the stream
  drops. For multi-worker durability move the stream to a Redis pub/sub or
  WebSockets once the job backend below is swapped.
- **Scope allowlist:** implemented via `RECON_SCOPE` (see above). For production,
  store the approved set per-project in the DB rather than one process-wide env
  var, so each engagement carries its own scope.
- **Fragile-device handling:** internal ranges hide printers/appliances/OT gear.
  Add an exclude list and gate aggressive scripts behind a flag.
- **AuthN/AuthZ**, DB → Postgres, and per-project scope storage.
```
