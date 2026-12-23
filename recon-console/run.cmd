@echo off
rem Starts the recon console on Windows (cmd.exe).
rem Prepends the tool directories to PATH so the plugins find the real binaries.
setlocal
cd /d "%~dp0"

if not exist ".venv" (
    python -m venv .venv
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)

for %%T in (httpx subfinder dnsx naabu tlsx katana nuclei) do set "PATH=%USERPROFILE%\tools\%%T;%PATH%"
set "PATH=%CD%\.venv\Scripts;%PATH%"

where nmap >nul 2>nul || (
    echo nmap not found on PATH - install it first ^(scoop install nmap^).
    exit /b 1
)

rem No --reload on Windows: uvicorn then picks the Selector event loop, where
rem asyncio.create_subprocess_exec raises NotImplementedError and every tool fails.
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8777
