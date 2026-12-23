# Starts the recon console on Windows.
# Prepends the tool directories to PATH so the plugins find the real binaries
# (nmap from scoop, ProjectDiscovery httpx, wafw00f from this venv) instead of
# the conda httpx that shadows it by default.
param([int]$Port = 8777)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$venv = Join-Path $PSScriptRoot ".venv"
if (-not (Test-Path $venv)) {
    python -m venv $venv
    & "$venv\Scripts\python.exe" -m pip install -r requirements.txt
}

# Each tool lives in its own folder under %USERPROFILE%\tools (httpx,
# Each tool lives in its own folder under %USERPROFILE%\tools (httpx,
# subfinder, dnsx, naabu, tlsx, katana, nuclei); put all of them ahead of the conda
# httpx that shadows it by default.
$toolDirs = "httpx", "subfinder", "dnsx", "naabu", "tlsx", "katana", "nuclei" |
    ForEach-Object { Join-Path $env:USERPROFILE "tools\$_" }
$env:PATH = (($toolDirs + (Join-Path $venv "Scripts")) -join ";") + ";" + $env:PATH

if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {
    Write-Host "nmap not found on PATH - install it first (scoop install nmap)." -ForegroundColor Red
    exit 1
}

# No --reload on Windows: uvicorn then picks the Selector event loop, where
# asyncio.create_subprocess_exec raises NotImplementedError and every tool fails.
& "$venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port $Port
