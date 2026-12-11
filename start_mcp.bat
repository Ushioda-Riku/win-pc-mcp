@echo off
chcp 65001 >nul
set "PYTHONUTF8=1"
setlocal enabledelayedexpansion
cd /d "%~dp0"

title Windows PC MCP Server (Tailscale Funnel)

echo ========================================================
echo   Windows PC MCP Server - One-Click Launcher
echo ========================================================
echo.

:: 1. Check Python
set "PY_CMD="
where python >nul 2>&1
if %errorlevel%==0 (
    set "PY_CMD=python"
) else (
    where py >nul 2>&1
    if %errorlevel%==0 (
        set "PY_CMD=py -3"
    )
)

if "%PY_CMD%"=="" (
    echo [ERROR] Python 3 が見つかりません。
    echo Microsoft Store または https://www.python.org/downloads/ から Python 3.10 以上をインストールしてください。
    pause
    exit /b 1
)

:: 2. Check Tailscale CLI
set "TS_CMD=tailscale"
where tailscale >nul 2>&1
if not %errorlevel%==0 (
    if exist "C:\Program Files\Tailscale\tailscale.exe" (
        set "TS_CMD=C:\Program Files\Tailscale\tailscale.exe"
    ) else (
        echo [ERROR] tailscale コマンドが見つかりません。
        echo Tailscale for Windows がインストール・起動されているか確認してください。
        pause
        exit /b 1
    )
)
set "TAILSCALE_BIN=%TS_CMD%"

:: 3. Setup venv on first run
if not exist ".venv\Scripts\python.exe" (
    echo [1/3] 初回セットアップ: Python仮想環境 ^(.venv^) を作成中...
    %PY_CMD% -m venv .venv
    if not %errorlevel%==0 (
        echo [ERROR] 仮想環境の作成に失敗しました。
        pause
        exit /b 1
    )
)

:: 4. Install dependencies if fastmcp is missing
".venv\Scripts\python.exe" -c "import fastmcp, uvicorn" >nul 2>&1
if not %errorlevel%==0 (
    echo [2/3] 依存パッケージ ^(fastmcp, uvicorn^) をインストール中...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>&1
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if not %errorlevel%==0 (
        echo [ERROR] パッケージのインストールに失敗しました。
        pause
        exit /b 1
    )
)

:: 4.5 Ensure ssh-agent service is running (best-effort)
sc query ssh-agent | findstr /I "RUNNING" >nul 2>&1
if not %errorlevel%==0 (
    echo [INFO] ssh-agent が停止しているため起動を試みます...
    net start ssh-agent >nul 2>&1
    if not %errorlevel%==0 (
        powershell -NoProfile -Command "Start-Service ssh-agent -ErrorAction SilentlyContinue" >nul 2>&1
    )
)

:: 4.6 Ensure Tailscale is connected (auto tailscale up if stopped)
"%TS_CMD%" status >nul 2>&1
if not %errorlevel%==0 (
    echo [INFO] Tailscale が切断されているため接続 ^(tailscale up^) を試みます...
    "%TS_CMD%" up
)

echo [3/3] MCPサーバーと Tailscale Funnel を起動します...
echo       終了するときは Ctrl+C を押してください ^(Funnelも自動でOFFになります^)。
echo.

".venv\Scripts\python.exe" server.py

echo.
echo [CLEANUP] Tailscale Funnel を停止しています...
"%TS_CMD%" funnel --https=443 off >nul 2>&1
echo 停止しました。
pause
