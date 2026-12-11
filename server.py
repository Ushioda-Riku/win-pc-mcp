"""Windows PC Remote MCP Server v2
(Streamable HTTP + OAuth 2.1 + Warm Shell Pool + Async Job Engine + DTOC + Tailnet Discovery).

Architectural pillars:
1. Pre-processing : Warm Persistent PowerShell Session Pool (eliminates cold-start penalty).
2. Core execution : Non-blocking Async Job Engine (MCP Tasks pattern) + Parallel Batch Fan-out + Tailnet Peer Discovery.
3. Post-processing: DTOC Reversible Content-Addressable Output Store (Head+Tail preservation + slice/grep recovery).
4. Safety         : OAuth 2.1 (PKCE S256 + RFC 7591 DCR + Passcode), Shadow Snapshot Rollback, Audit Log.
"""

from __future__ import annotations

import atexit
import base64
import concurrent.futures
import ctypes
import datetime
import fnmatch
import hashlib
import hmac
import html
import inspect
import json
import os
import platform
import queue
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import uvicorn
from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

BASE_DIR = Path(__file__).parent
PORT = int(os.environ.get("MCP_PORT", "8765"))
PASSWORD_FILE = BASE_DIR / ".mcp_password"
OAUTH_STATE_FILE = BASE_DIR / ".mcp_oauth_state.json"
AUDIT_LOG_FILE = BASE_DIR / "mcp_audit.log"
OUTPUT_STORE_DIR = BASE_DIR / ".mcp_outputs"
SNAPSHOT_DIR = BASE_DIR / ".mcp_snapshots"
TAILSCALE_BIN = os.environ.get("TAILSCALE_BIN", "tailscale")

MAX_INLINE_CHARS = 12000
HEAD_CHARS = 5000
TAIL_CHARS = 5000
MAX_OUTPUT_FILES = 200
MAX_SNAPSHOTS_PER_FILE = 5

ACCESS_TOKEN_TTL = 3600           # 1 hour
REFRESH_TOKEN_TTL = 86400 * 30    # 30 days
AUTH_CODE_TTL = 300               # 5 minutes

# Catastrophic command patterns blocked as a safety guardrail
BLOCKED_PATTERNS = [
    r"(?i)\bformat\s+[a-z]:",
    r"(?i)\bdiskpart\b",
    r"(?i)\brm\s+-rf\s+/($|\s)",
    r"(?i)\brd\s+/s\s+/q\s+[a-z]:\\?\s*$",
    r"(?i)\bdel\s+/[fqsa]+\s+[a-z]:\\\*",
    r"(?i)\bshutdown\s+/[sr]\s+/t\s+0\b",
]

SKIP_SEARCH_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".mcp_outputs", ".mcp_snapshots"}

mcp = FastMCP("Windows-PC-MCP")

import v3_extensions as v3
import tui_dashboard as tui

activity_ring = tui.ActivityRing()
_TUI_ACTIVE = False


def _now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _log(msg: str) -> None:
    activity_ring.push(msg)
    line = f"[{_now()}] {msg}"
    if not _TUI_ACTIVE:
        print(line, flush=True)
    try:
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def _is_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _decode_bytes(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", "cp932", "mbcs"):
        try:
            return data.decode(enc)
        except Exception:
            continue
    return data.decode("utf-8", errors="replace")


def _check_blocked(command: str) -> str | None:
    for pat in BLOCKED_PATTERNS:
        if re.search(pat, command):
            return f"安全ガードによりブロックされたコマンドパターンに一致しました: {pat}"
    return None


def _build_shell_args(command: str, shell: str) -> list[str]:
    sh = shell.strip().lower()
    if sh == "cmd":
        return ["cmd.exe", "/c", command]
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"{command}"
    )
    pwsh = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
    return [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped]


def _kill_process_tree(pid: int) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
            )
            return
        except Exception:
            pass
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass


# =============================================================================
# Subsystem 1: DTOC Reversible Output Store (Head+Tail + Slice/Grep Recovery)
# =============================================================================


class OutputStore:
    def __init__(self, store_dir: Path, max_files: int = MAX_OUTPUT_FILES):
        self.store_dir = store_dir
        self.max_files = max_files
        self.lock = threading.Lock()
        self.store_dir.mkdir(parents=True, exist_ok=True)

    def _prune_locked(self) -> None:
        files = sorted(self.store_dir.glob("out_*.txt"), key=lambda p: p.stat().st_mtime)
        excess = len(files) - self.max_files
        for p in files[: max(0, excess)]:
            p.unlink(missing_ok=True)

    def store(self, full_text: str) -> str:
        digest = hashlib.sha256(full_text.encode("utf-8", errors="replace")).hexdigest()[:12]
        oid = f"out_{int(time.time())}_{digest}"
        with self.lock:
            (self.store_dir / f"{oid}.txt").write_text(full_text, encoding="utf-8")
            self._prune_locked()
        return oid

    def compress_reversible(self, text: str, max_chars: int = MAX_INLINE_CHARS) -> str:
        if len(text) <= max_chars:
            return text
        oid = self.store(text)
        total_lines = text.count("\n") + 1
        head = text[:HEAD_CHARS]
        tail = text[-TAIL_CHARS:]
        omitted = len(text) - len(head) - len(tail)
        return (
            f"{head}\n\n"
            f"... [DTOC省略: {omitted:,}文字省略 / 全{len(text):,}文字・{total_lines:,}行 | "
            f"output_id: {oid} — 中間部分は read_output_slice(output_id='{oid}', offset=..., limit=..., grep=...) で完全復元可能] ...\n\n"
            f"{tail}"
        )

    def read_slice(self, output_id: str, offset: int = 1, limit: int = 200, grep: str = "") -> str:
        if not re.fullmatch(r"out_[0-9]+_[0-9a-f]+", output_id):
            return f"ERROR: 不正な output_id 形式です: {output_id}"
        target = self.store_dir / f"{output_id}.txt"
        if not target.is_file():
            return f"ERROR: output_id が見つかりません（期限切れまたは削除済み）: {output_id}"
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        start_idx = max(0, offset - 1)
        lim = max(1, min(limit, 1000))

        if grep:
            try:
                rx = re.compile(grep, re.IGNORECASE)
                matched = [(i + 1, ln) for i, ln in enumerate(lines) if rx.search(ln)]
            except re.error:
                low = grep.lower()
                matched = [(i + 1, ln) for i, ln in enumerate(lines) if low in ln.lower()]
            sliced = matched[start_idx : start_idx + lim]
            header = f"[output_id: {output_id} | grep='{grep}' | matched={len(matched)} / total_lines={total}]"
            body = "\n".join(f"{n}: {ln}" for n, ln in sliced) if sliced else "(no matches)"
            return f"{header}\n{body}"

        sliced = lines[start_idx : start_idx + lim]
        header = f"[output_id: {output_id} | lines {start_idx + 1}-{start_idx + len(sliced)} / {total}]"
        body = "\n".join(f"{start_idx + i + 1}: {ln}" for i, ln in enumerate(sliced))
        return f"{header}\n{body}"


output_store = OutputStore(OUTPUT_STORE_DIR)


# =============================================================================
# Subsystem 2: Warm Persistent PowerShell Session Pool
# =============================================================================


class PersistentShellSession:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.lock = threading.Lock()
        self.last_used = time.time()
        self.initialized_profile: str | None = None
        self._q: queue.Queue[str | None] = queue.Queue()
        pwsh = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
        self.proc = subprocess.Popen(
            [pwsh, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-Command", "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        # Initialize UTF-8 encoding once
        self._write_line(
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            "function prompt { '' }"
        )
        # Drain startup banner using a warm-up sentinel
        self.execute("$null", timeout=15)

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                self._q.put(_decode_bytes(raw).rstrip("\r\n"))
        finally:
            self._q.put(None)

    def _write_line(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def is_alive(self) -> bool:
        return self.proc.poll() is None

    def execute(self, command: str, timeout: int = 30) -> str:
        with self.lock:
            self.last_used = time.time()
            if not self.is_alive():
                raise RuntimeError("Shell session has terminated")
            sentinel = f"__MCP_DONE_{secrets.token_hex(8)}__"
            # Drain any stale lines
            while not self._q.empty():
                try:
                    self._q.get_nowait()
                except queue.Empty:
                    break

            # Encode command as UTF-8 Base64 so multi-line & special chars execute cleanly
            b64 = base64.b64encode(command.encode("utf-8")).decode("ascii")
            wrapper = (
                f"$__c = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}')); "
                f"$global:LASTEXITCODE = 0; "
                f"try {{ Invoke-Expression $__c *>&1 | Out-String -Stream }} "
                f"catch {{ Write-Output ('ERROR: ' + $_.Exception.Message); $global:LASTEXITCODE = 1 }}; "
                f"Write-Output ('{sentinel}:' + $global:LASTEXITCODE)"
            )
            self._write_line(wrapper)

            lines: list[str] = []
            deadline = time.time() + max(1, min(timeout, 300))
            exit_code = 0
            while True:
                rem = deadline - time.time()
                if rem <= 0:
                    return f"ERROR: セッション '{self.session_id}' でタイムアウトしました ({timeout}秒)"
                try:
                    item = self._q.get(timeout=min(rem, 0.25))
                except queue.Empty:
                    if not self.is_alive():
                        return "ERROR: シェルプロセスが予期せず終了しました"
                    continue
                if item is None:
                    return "ERROR: シェル出力ストリームが閉じられました"
                if item.startswith(sentinel + ":"):
                    try:
                        exit_code = int(item.split(":", 1)[1].strip() or "0")
                    except ValueError:
                        exit_code = 0
                    break
                lines.append(item)

            body = "\n".join(lines).strip()
            raw_out = f"session_id: {self.session_id}\nexit_code: {exit_code}\n--- output ---\n{body or '(no output)'}"
            return output_store.compress_reversible(raw_out)

    def close(self) -> None:
        if self.is_alive():
            _kill_process_tree(self.proc.pid)


class ShellPool:
    def __init__(self, max_sessions: int = 8, idle_ttl: int = 1800):
        self.max_sessions = max_sessions
        self.idle_ttl = idle_ttl
        self.lock = threading.Lock()
        self.sessions: dict[str, PersistentShellSession] = {}

    def _evict_locked(self) -> None:
        now = time.time()
        dead = [k for k, s in self.sessions.items() if (not s.is_alive()) or (now - s.last_used > self.idle_ttl)]
        for k in dead:
            self.sessions.pop(k).close()
        while len(self.sessions) >= self.max_sessions:
            oldest = min(self.sessions.items(), key=lambda kv: kv[1].last_used)[0]
            self.sessions.pop(oldest).close()

    def get_or_create(self, session_id: str) -> PersistentShellSession:
        with self.lock:
            s = self.sessions.get(session_id)
            if s and s.is_alive():
                return s
            if s:
                self.sessions.pop(session_id, None)
            self._evict_locked()
            s = PersistentShellSession(session_id)
            self.sessions[session_id] = s
            return s

    def close(self, session_id: str) -> bool:
        with self.lock:
            s = self.sessions.pop(session_id, None)
        if s:
            s.close()
            return True
        return False

    def close_all(self) -> None:
        with self.lock:
            all_s = list(self.sessions.values())
            self.sessions.clear()
        for s in all_s:
            s.close()


shell_pool = ShellPool()
atexit.register(shell_pool.close_all)


# =============================================================================
# Subsystem 3: Durable Non-Blocking Async Job Engine (MCP Tasks pattern)
# =============================================================================


class JobRecord:
    def __init__(self, job_id: str, command: str, proc: subprocess.Popen):
        self.job_id = job_id
        self.command = command
        self.proc = proc
        self.pid = proc.pid
        self.status = "working"  # working | completed | failed | cancelled
        self.exit_code: int | None = None
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.chunks: list[str] = []
        self.lock = threading.Lock()


class JobManager:
    def __init__(self, max_jobs: int = 64):
        self.max_jobs = max_jobs
        self.lock = threading.Lock()
        self.jobs: dict[str, JobRecord] = {}

    def _prune_locked(self) -> None:
        if len(self.jobs) <= self.max_jobs:
            return
        done = sorted(
            [j for j in self.jobs.values() if j.status != "working"],
            key=lambda j: j.finished_at or j.started_at,
        )
        for j in done[: max(0, len(self.jobs) - self.max_jobs)]:
            self.jobs.pop(j.job_id, None)

    def start(self, command: str, shell: str, cwd: str | None, admin: bool) -> dict:
        args = _build_shell_args(command, shell)
        if admin and not _is_admin():
            sudo_path = shutil.which("sudo")
            if not sudo_path:
                raise RuntimeError("sudo が見つかりません")
            sudo_args = [sudo_path, "--disable-input"]
            if cwd:
                sudo_args.extend(["--chdir", cwd])
            args = sudo_args + args

        proc = subprocess.Popen(
            args,
            cwd=cwd or None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        job_id = f"job_{secrets.token_hex(8)}"
        rec = JobRecord(job_id, command, proc)
        with self.lock:
            self.jobs[job_id] = rec
            self._prune_locked()

        def _watch():
            assert proc.stdout is not None
            try:
                for raw in iter(proc.stdout.readline, b""):
                    text = _decode_bytes(raw)
                    with rec.lock:
                        rec.chunks.append(text)
            finally:
                rc = proc.wait()
                with rec.lock:
                    rec.exit_code = rc
                    rec.finished_at = time.time()
                    if rec.status != "cancelled":
                        rec.status = "completed" if rc == 0 else "failed"

        threading.Thread(target=_watch, daemon=True).start()
        return {
            "job_id": job_id,
            "status": "working",
            "pid": proc.pid,
            "started_at": datetime.datetime.fromtimestamp(rec.started_at).isoformat(timespec="seconds"),
        }

    def poll(self, job_id: str, tail_chars: int = 8000) -> dict:
        with self.lock:
            rec = self.jobs.get(job_id)
        if not rec:
            return {"error": f"job_id が見つかりません: {job_id}"}
        with rec.lock:
            full = "".join(rec.chunks)
            elapsed = round((rec.finished_at or time.time()) - rec.started_at, 2)
            out = output_store.compress_reversible(full, max_chars=max(1000, tail_chars))
            return {
                "job_id": rec.job_id,
                "status": rec.status,
                "exit_code": rec.exit_code,
                "elapsed_sec": elapsed,
                "output_chars": len(full),
                "output": out,
            }

    def cancel(self, job_id: str) -> dict:
        with self.lock:
            rec = self.jobs.get(job_id)
        if not rec:
            return {"error": f"job_id が見つかりません: {job_id}"}
        with rec.lock:
            if rec.status == "working":
                rec.status = "cancelled"
                rec.finished_at = time.time()
                pid = rec.pid
            else:
                pid = None
        if pid is not None:
            _kill_process_tree(pid)
        return {"job_id": rec.job_id, "status": rec.status}

    def list_all(self) -> list[dict]:
        with self.lock:
            recs = list(self.jobs.values())
        items = []
        for r in sorted(recs, key=lambda x: x.started_at, reverse=True):
            with r.lock:
                items.append(
                    {
                        "job_id": r.job_id,
                        "status": r.status,
                        "exit_code": r.exit_code,
                        "elapsed_sec": round((r.finished_at or time.time()) - r.started_at, 2),
                        "command": r.command[:100],
                    }
                )
        return items

    def cancel_all(self) -> None:
        with self.lock:
            working = [j.job_id for j in self.jobs.values() if j.status == "working"]
        for jid in working:
            self.cancel(jid)


job_manager = JobManager()
atexit.register(job_manager.cancel_all)


# =============================================================================
# Subsystem 4: Shadow Snapshot Store for Safe Rollback
# =============================================================================


class SnapshotStore:
    def __init__(self, snap_dir: Path):
        self.snap_dir = snap_dir
        self.lock = threading.Lock()
        self.snap_dir.mkdir(parents=True, exist_ok=True)

    def _key_dir(self, target: Path) -> Path:
        key = hashlib.sha256(str(target.resolve()).lower().encode("utf-8")).hexdigest()[:16]
        d = self.snap_dir / key
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save_preimage(self, target: Path) -> None:
        if not target.is_file():
            return
        with self.lock:
            d = self._key_dir(target)
            ts = f"{time.time_ns()}.bak"
            (d / ts).write_bytes(target.read_bytes())
            snaps = sorted(d.glob("*.bak"))
            for old in snaps[: max(0, len(snaps) - MAX_SNAPSHOTS_PER_FILE)]:
                old.unlink(missing_ok=True)

    def restore_latest(self, target: Path) -> bool:
        with self.lock:
            d = self._key_dir(target)
            snaps = sorted(d.glob("*.bak"))
            if not snaps:
                return False
            latest = snaps[-1]
            data = latest.read_bytes()
            tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
            latest.unlink(missing_ok=True)
            return True


snapshot_store = SnapshotStore(SNAPSHOT_DIR)


def _run_subprocess(args: list[str], cwd: str | None, timeout: int) -> str:
    try:
        proc = subprocess.run(
            args,
            cwd=cwd or None,
            capture_output=True,
            timeout=max(1, min(timeout, 300)),
            shell=False,
        )
        stdout = _decode_bytes(proc.stdout)
        stderr = _decode_bytes(proc.stderr)
        parts = [f"exit_code: {proc.returncode}"]
        if stdout.strip():
            parts.append(f"--- stdout ---\n{stdout}")
        if stderr.strip():
            parts.append(f"--- stderr ---\n{stderr}")
        if not stdout.strip() and not stderr.strip():
            parts.append("(no output)")
        return output_store.compress_reversible("\n".join(parts))
    except subprocess.TimeoutExpired:
        return f"ERROR: コマンドがタイムアウトしました ({timeout}秒)"
    except FileNotFoundError as e:
        return f"ERROR: 実行ファイルが見つかりません: {e}"
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


# =============================================================================
# MCP Tools
# =============================================================================


@mcp.tool()
def get_system_info() -> str:
    """Windows PCの基本情報（ホスト名、OS、ユーザー、管理者権限、sudo有無、ディスク空き容量）を取得します。"""
    _log("[TOOL] get_system_info")
    disk = shutil.disk_usage(Path.home().anchor or "C:\\")
    info = {
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "user": os.environ.get("USERNAME", os.environ.get("USER", "unknown")),
        "is_admin": _is_admin(),
        "sudo_available": shutil.which("sudo") is not None,
        "cwd": os.getcwd(),
        "disk_free_gb": round(disk.free / (1024**3), 2),
        "disk_total_gb": round(disk.total / (1024**3), 2),
    }
    return json.dumps(info, ensure_ascii=False, indent=2)


@mcp.tool()
def run_command(
    command: str,
    shell: str = "powershell",
    working_dir: str = "",
    timeout: int = 30,
) -> str:
    """Windows PC上で通常権限のコマンドを実行します（長出力はDTOC可逆圧縮でHead+Tail保持＋output_id返却）。"""
    _log(f"[TOOL] run_command ({shell}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        _log(f"[BLOCKED] {blocked}")
        return f"ERROR: {blocked}"

    cwd = working_dir.strip() or None
    if cwd and not Path(cwd).is_dir():
        return f"ERROR: 指定された作業ディレクトリが存在しません: {cwd}"

    args = _build_shell_args(command, shell)
    return _run_subprocess(args, cwd=cwd, timeout=timeout)


@mcp.tool()
def run_admin_command(
    command: str,
    shell: str = "powershell",
    working_dir: str = "",
    timeout: int = 60,
) -> str:
    """管理者権限に昇格してコマンドを実行します（Windows 11の sudo を使用、または既に管理者起動済みなら直接実行）。"""
    _log(f"[TOOL] run_admin_command ({shell}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        _log(f"[BLOCKED] {blocked}")
        return f"ERROR: {blocked}"

    cwd = working_dir.strip() or None
    if cwd and not Path(cwd).is_dir():
        return f"ERROR: 指定された作業ディレクトリが存在しません: {cwd}"

    base_args = _build_shell_args(command, shell)

    if _is_admin():
        return _run_subprocess(base_args, cwd=cwd, timeout=timeout)

    sudo_path = shutil.which("sudo")
    if not sudo_path:
        return (
            "ERROR: sudo コマンドが見つかりません。"
            "Windows設定 > システム > 詳細設定で「sudoの有効化」をオンにするか、"
            "start_mcp.bat を「管理者として実行」してください。"
        )

    sudo_args = [sudo_path, "--disable-input"]
    if cwd:
        sudo_args.extend(["--chdir", cwd])
    sudo_args.extend(base_args)

    result = _run_subprocess(sudo_args, cwd=cwd, timeout=timeout)
    if "disableInput" in result or "inline" in result.lower() or "configuration" in result.lower():
        result += (
            "\n[HINT] sudo の構成を「入力を閉じる (disableInput)」または「インライン (normal)」に変更してください。"
        )
    return result


@mcp.tool()
def shell_exec(command: str, session_id: str = "default", timeout: int = 30, profile: str = "") -> str:
    """常駐PowerShellセッション上で超低遅延コマンド実行を行います（profile指定で初回に環境変数・作業フォルダ・初期化コマンドを自動適用）。"""
    _log(f"[TOOL] shell_exec ({session_id}, profile={profile or '-'}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        _log(f"[BLOCKED] {blocked}")
        return f"ERROR: {blocked}"
    try:
        sess = shell_pool.get_or_create(session_id)
        if profile.strip() and sess.initialized_profile != profile.strip():
            prof = profile_store.get(profile.strip())
            if not prof:
                return f"ERROR: プロファイルが見つかりません: {profile}"
            prelude = v3.build_powershell_profile_prelude(prof)
            if prelude:
                sess.execute(prelude, timeout=timeout)
            sess.initialized_profile = profile.strip()
        return sess.execute(command, timeout=timeout)
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


@mcp.tool()
def close_shell(session_id: str = "default") -> str:
    """常駐PowerShellセッションを終了してリソースを解放します。"""
    _log(f"[TOOL] close_shell ({session_id})")
    closed = shell_pool.close(session_id)
    return f"OK: session '{session_id}' closed" if closed else f"INFO: session '{session_id}' was not active"


@mcp.tool()
def start_job(command: str, shell: str = "powershell", working_dir: str = "", admin: bool = False) -> str:
    """長時間コマンドを非同期バックグラウンドジョブとして即座に起動し、待たずに job_id を返します。"""
    _log(f"[TOOL] start_job ({shell}, admin={admin}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        _log(f"[BLOCKED] {blocked}")
        return json.dumps({"error": blocked}, ensure_ascii=False)

    cwd = working_dir.strip() or None
    if cwd and not Path(cwd).is_dir():
        return json.dumps({"error": f"作業ディレクトリが存在しません: {cwd}"}, ensure_ascii=False)
    try:
        info = job_manager.start(command, shell=shell, cwd=cwd, admin=admin)
        return json.dumps(info, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"error": f"{type(e).__name__}: {e}"}, ensure_ascii=False)


@mcp.tool()
def poll_job(job_id: str, tail_chars: int = 8000) -> str:
    """非同期ジョブの状態（working/completed/failed/cancelled）と最新の出力を取得します。"""
    return json.dumps(job_manager.poll(job_id, tail_chars=tail_chars), ensure_ascii=False)


@mcp.tool()
def cancel_job(job_id: str) -> str:
    """実行中の非同期ジョブを子プロセスツリーごと安全にキャンセルします。"""
    _log(f"[TOOL] cancel_job: {job_id}")
    return json.dumps(job_manager.cancel(job_id), ensure_ascii=False)


@mcp.tool()
def list_jobs() -> str:
    """実行中および直近の非同期ジョブ一覧を返します。"""
    return json.dumps({"jobs": job_manager.list_all()}, ensure_ascii=False, indent=2)


@mcp.tool()
def dispatch_batch(
    commands: list[str],
    shell: str = "powershell",
    working_dir: str = "",
    max_workers: int = 6,
    timeout: int = 60,
) -> str:
    """複数コマンドをマルチスレッドで一斉に並列実行（Fan-out/Fan-in）して結果を集約返却します。"""
    _log(f"[TOOL] dispatch_batch ({len(commands)} cmds, shell={shell})")
    cwd = working_dir.strip() or None
    if cwd and not Path(cwd).is_dir():
        return json.dumps({"error": f"作業ディレクトリが存在しません: {cwd}"}, ensure_ascii=False)

    workers = max(1, min(max_workers, 16, len(commands) or 1))

    def _run_one(idx_cmd: tuple[int, str]) -> dict:
        idx, cmd = idx_cmd
        blocked = _check_blocked(cmd)
        if blocked:
            return {"index": idx, "command": cmd, "error": blocked, "output": ""}
        t0 = time.perf_counter()
        out = _run_subprocess(_build_shell_args(cmd, shell), cwd=cwd, timeout=timeout)
        return {
            "index": idx,
            "command": cmd,
            "elapsed_sec": round(time.perf_counter() - t0, 3),
            "output": out,
        }

    t_all = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_run_one, enumerate(commands)))
    return json.dumps(
        {"total_elapsed_sec": round(time.perf_counter() - t_all, 3), "results": results},
        ensure_ascii=False,
    )


@mcp.tool()
def read_output_slice(output_id: str, offset: int = 1, limit: int = 200, grep: str = "") -> str:
    """DTOCで省略されたコマンド出力（output_id）の任意行範囲またはgrep一致行を完全復元します。"""
    return output_store.read_slice(output_id=output_id, offset=offset, limit=limit, grep=grep)


@mcp.tool()
def list_directory(path: str = ".") -> str:
    """指定したフォルダ内のファイル・サブフォルダ一覧を返します。"""
    _log(f"[TOOL] list_directory: {path}")
    target = Path(path).expanduser()
    if not target.exists():
        return f"ERROR: パスが存在しません: {target}"
    if not target.is_dir():
        return f"ERROR: フォルダではありません: {target}"

    entries = []
    for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        kind = "[DIR] " if item.is_dir() else "[FILE]"
        size = f" ({item.stat().st_size:,} B)" if item.is_file() else ""
        entries.append(f"{kind} {item.name}{size}")
        if len(entries) >= 200:
            entries.append("... (200件まで表示)")
            break
    return "\n".join(entries) if entries else "(empty directory)"


@mcp.tool()
def read_file(path: str, max_chars: int = 20000) -> str:
    """ローカルのテキストファイルを読み込みます。"""
    _log(f"[TOOL] read_file: {path}")
    target = Path(path).expanduser()
    if not target.is_file():
        return f"ERROR: ファイルが存在しません: {target}"
    raw = target.read_bytes()
    return output_store.compress_reversible(_decode_bytes(raw), max_chars=max_chars)


@mcp.tool()
def write_file(path: str, content: str) -> str:
    """ローカルにテキストファイルをUTF-8で原子的に保存します（既存ファイルは自動でスナップショット退避）。"""
    _log(f"[TOOL] write_file: {path}")
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    snapshot_store.save_preimage(target)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(content.encode("utf-8"))
    os.replace(tmp, target)
    return f"OK: {target} ({len(content)} chars written)"


@mcp.tool()
def patch_file(path: str, old_text: str, new_text: str, replace_all: bool = False) -> str:
    """ファイルの指定箇所だけを原子的に差分置換します（変更前に自動でスナップショット退避し rollback_file 可能）。"""
    _log(f"[TOOL] patch_file: {path}")
    target = Path(path).expanduser()
    if not target.is_file():
        return f"ERROR: ファイルが存在しません: {target}"
    content = _decode_bytes(target.read_bytes())
    count = content.count(old_text)
    if count == 0:
        return "ERROR: old_text がファイル内に見つかりませんでした。"
    if count > 1 and not replace_all:
        return f"ERROR: old_text が {count} 箇所に一致しました。より一意な文脈を指定するか replace_all=True にしてください。"

    snapshot_store.save_preimage(target)
    updated = content.replace(old_text, new_text) if replace_all else content.replace(old_text, new_text, 1)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(updated.encode("utf-8"))
    os.replace(tmp, target)
    return f"OK: {target} ({count if replace_all else 1} replacement(s) applied; snapshot saved)"


@mcp.tool()
def rollback_file(path: str) -> str:
    """write_file / patch_file で変更する直前のスナップショットへファイルを1回で復元します。"""
    _log(f"[TOOL] rollback_file: {path}")
    target = Path(path).expanduser()
    if snapshot_store.restore_latest(target):
        return f"OK: {target} を直前のスナップショットへ復元しました"
    return f"ERROR: 復元可能なスナップショットが見つかりません: {target}"


@mcp.tool()
def search_files(root_dir: str, query: str, glob_pattern: str = "*", max_results: int = 50) -> str:
    """指定フォルダ配下のテキストファイルから文字列／正規表現を高速検索します。"""
    _log(f"[TOOL] search_files: {root_dir} query={query}")
    root = Path(root_dir).expanduser()
    if not root.is_dir():
        return f"ERROR: フォルダが存在しません: {root}"
    try:
        rx = re.compile(query, re.IGNORECASE)
    except re.error:
        rx = re.compile(re.escape(query), re.IGNORECASE)

    hits: list[str] = []
    lim = max(1, min(max_results, 200))
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_SEARCH_DIRS]
        for fname in filenames:
            if not fnmatch.fnmatch(fname, glob_pattern):
                continue
            p = Path(dirpath) / fname
            try:
                if p.stat().st_size > 2 * 1024 * 1024:
                    continue
                raw = p.read_bytes()
                if b"\x00" in raw[:1024]:
                    continue
                for lineno, line in enumerate(_decode_bytes(raw).splitlines(), start=1):
                    if rx.search(line):
                        hits.append(f"{p}:{lineno}: {line.strip()[:200]}")
                        if len(hits) >= lim:
                            return "\n".join(hits) + f"\n... (上限 {lim} 件に達しました)"
            except Exception:
                continue
    return "\n".join(hits) if hits else "(no matches)"


@mcp.tool()
def list_tailnet_peers() -> str:
    """Tailscale Tailnet 内の自ノードと他デバイス一覧（オンライン状態・OS・IP・DNS名）を取得します。"""
    _log("[TOOL] list_tailnet_peers")
    try:
        out = subprocess.check_output([TAILSCALE_BIN, "status", "--json"], stderr=subprocess.STDOUT, timeout=10)
        data = json.loads(_decode_bytes(out))
        s = data.get("Self", {})
        self_info = {
            "hostname": s.get("HostName"),
            "dns_name": (s.get("DNSName") or "").rstrip("."),
            "os": s.get("OS"),
            "ips": s.get("TailscaleIPs", []),
            "online": s.get("Online", True),
        }
        peers = []
        for p in (data.get("Peer") or {}).values():
            peers.append(
                {
                    "hostname": p.get("HostName"),
                    "dns_name": (p.get("DNSName") or "").rstrip("."),
                    "os": p.get("OS"),
                    "ips": p.get("TailscaleIPs", []),
                    "online": p.get("Online", False),
                }
            )
        peers.sort(key=lambda x: (not x["online"], x["hostname"] or ""))
        return json.dumps({"self": self_info, "peers": peers}, ensure_ascii=False, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Tailscale status取得失敗: {e}", "self": {}, "peers": []}, ensure_ascii=False)


@mcp.tool()
def remote_exec(peer_host: str, command: str, user: str = "", timeout: int = 30) -> str:
    """Tailnet内の他デバイス（SSH/Tailscale SSH対応ノード）へ非対話コマンドをリモート実行します。"""
    _log(f"[TOOL] remote_exec ({peer_host}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        _log(f"[BLOCKED] {blocked}")
        return f"ERROR: {blocked}"
    if not user.strip():
        fast_args = v3.build_gpgpu_exec_args(peer_host, command)
        if fast_args:
            return _run_subprocess(fast_args, cwd=None, timeout=timeout)
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return "ERROR: OpenSSH クライアント (ssh) が見つかりません。"
    target = f"{user}@{peer_host}" if user.strip() else peer_host.strip()
    args = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "StrictHostKeyChecking=accept-new",
        target,
        command,
    ]
    return _run_subprocess(args, cwd=None, timeout=timeout)


# =============================================================================
# Subsystem 5 (v3): DSH Profiles + Persistent SSH Pool + GPU Queue & DAG
# =============================================================================

PROFILES_FILE = BASE_DIR / ".mcp_profiles.json"
GPU_QUEUE_FILE = BASE_DIR / ".mcp_gpu_queue.json"

profile_store = v3.ProfileStore(PROFILES_FILE)
ssh_pool = v3.SSHSessionPool(_decode_bytes, _kill_process_tree, output_store.compress_reversible)
gpu_queue = v3.GPUJobQueue(
    GPU_QUEUE_FILE,
    profile_store,
    _build_shell_args,
    _decode_bytes,
    _kill_process_tree,
    output_store.compress_reversible,
)
atexit.register(ssh_pool.close_all)
atexit.register(gpu_queue.shutdown)


@mcp.tool()
def save_profile(
    name: str,
    target: str = "local",
    working_dir: str = "",
    env: dict[str, str] | None = None,
    init_commands: list[str] | None = None,
) -> str:
    """DSH風の再利用可能な環境プロファイル（作業フォルダ・環境変数・初期化コマンド・接続先）を保存します。"""
    _log(f"[TOOL] save_profile: {name} (target={target})")
    rec = profile_store.save(name=name, target=target, working_dir=working_dir, env=env, init_commands=init_commands)
    return json.dumps(rec, ensure_ascii=False, indent=2)


@mcp.tool()
def list_profiles() -> str:
    """保存済みの環境プロファイル一覧を返します。"""
    return json.dumps({"profiles": profile_store.list_all()}, ensure_ascii=False, indent=2)


@mcp.tool()
def delete_profile(name: str) -> str:
    """環境プロファイルを削除します。"""
    _log(f"[TOOL] delete_profile: {name}")
    ok = profile_store.delete(name)
    return f"OK: profile '{name}' deleted" if ok else f"INFO: profile '{name}' not found"


@mcp.tool()
def list_ssh_hosts() -> str:
    """~/.ssh/config に定義されているSSHホストエイリアス一覧を取得します（秘密鍵は読み取りません）。"""
    _log("[TOOL] list_ssh_hosts")
    return json.dumps({"hosts": v3.parse_ssh_config_hosts()}, ensure_ascii=False, indent=2)


@mcp.tool()
def ssh_session_exec(
    host: str,
    command: str,
    session_id: str = "default",
    timeout: int = 60,
    profile: str = "",
) -> str:
    """SSH先（SSH先ホスト等）へ常駐セッションを張り、環境変数・cd・conda等を保持したまま高速コマンド実行します。"""
    _log(f"[TOOL] ssh_session_exec ({host}:{session_id}, profile={profile or '-'}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        _log(f"[BLOCKED] {blocked}")
        return f"ERROR: {blocked}"
    try:
        sess = ssh_pool.get_or_create(host.strip(), session_id.strip() or "default")
        if profile.strip() and sess.initialized_profile != profile.strip():
            prof = profile_store.get(profile.strip())
            if not prof:
                return f"ERROR: プロファイルが見つかりません: {profile}"
            prelude = v3.build_posix_profile_prelude(prof)
            if prelude:
                sess.execute(prelude, timeout=timeout)
            sess.initialized_profile = profile.strip()
        return sess.execute(command, timeout=timeout)
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


@mcp.tool()
def close_ssh_session(host: str, session_id: str = "default") -> str:
    """常駐SSHセッションを閉じます。"""
    _log(f"[TOOL] close_ssh_session ({host}:{session_id})")
    ok = ssh_pool.close(host.strip(), session_id.strip() or "default")
    return f"OK: SSH session '{host}:{session_id}' closed" if ok else f"INFO: SSH session '{host}:{session_id}' not active"


@mcp.tool()
def gpgpu_batch_exec(host: str, commands: list[str], mode: str = "par", timeout: int = 120) -> str:
    """1-RTT多重化トンネル経由で複数コマンドを並列(par)または逐次フェイルファスト(seq)で一括実行します。"""
    _log(f"[TOOL] gpgpu_batch_exec ({host}, mode={mode}, n={len(commands)})")
    for c in commands:
        blocked = _check_blocked(c)
        if blocked:
            return f"ERROR: {blocked}"
    m = "seq" if mode.strip().lower() == "seq" else "par"
    return v3.gpgpu_run_subcmd(["batch", host.strip(), m, *commands], _decode_bytes, timeout=timeout)


@mcp.tool()
def gpgpu_log_exec(host: str, command: str, timeout: int = 300) -> str:
    """リモートコマンドの全出力をサーバー側で64KiB独立圧縮アーカイブ(.slog)化し、1KB未満の構造化JSONダイジェストのみ返却します。"""
    _log(f"[TOOL] gpgpu_log_exec ({host}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        return f"ERROR: {blocked}"
    return v3.gpgpu_run_subcmd(["logexec", host.strip(), command], _decode_bytes, timeout=timeout)


@mcp.tool()
def gpgpu_log_seek(host: str, slog_path: str, start_line: int, end_line: int) -> str:
    """gpgpu_log_exec で作成したサーバー側 .slog アーカイブから指定行範囲のみO(log F)シークで取得します。"""
    _log(f"[TOOL] gpgpu_log_seek ({host}): {slog_path} [{start_line}..{end_line}]")
    return v3.gpgpu_run_subcmd(
        ["logseek", host.strip(), slog_path.strip(), str(max(1, start_line)), str(max(start_line, end_line))],
        _decode_bytes,
        timeout=30,
    )


@mcp.tool()
def gpgpu_delta_sync(host: str, local_path: str, remote_path: str, dtype: str = "bytes", timeout: int = 300) -> str:
    """FastCDC Gearhash差分同期とBF16/FP16バイトグループ圧縮(ZipNN方式)でファイルを高速同期します。"""
    _log(f"[TOOL] gpgpu_delta_sync ({host}): {local_path} -> {remote_path} (dtype={dtype})")
    args = ["sync", host.strip(), local_path.strip(), remote_path.strip()]
    dt = dtype.strip().lower()
    if dt == "bf16":
        args.append("--bf16")
    elif dt == "fp16":
        args.append("--fp16")
    return v3.gpgpu_run_subcmd(args, _decode_bytes, timeout=timeout)


@mcp.tool()
def dsh_exec(hosts: list[str], command: str, timeout: int = 60) -> str:
    """DSH/PDSH風に複数ホスト（SSH先や'local'）へ同一コマンドを並列一斉実行してノード別出力を集約します。"""
    _log(f"[TOOL] dsh_exec ({hosts}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        return json.dumps({"error": blocked}, ensure_ascii=False)

    def _run_host(h: str) -> tuple[str, dict]:
        t0 = time.perf_counter()
        if h == "local":
            out = _run_subprocess(_build_shell_args(command, "powershell"), cwd=None, timeout=timeout)
        else:
            out = remote_exec(peer_host=h, command=command, timeout=timeout)
        return h, {"elapsed_sec": round(time.perf_counter() - t0, 3), "output": out}

    workers = max(1, min(12, len(hosts) or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        res = dict(ex.map(_run_host, hosts))
    return json.dumps({"results": res}, ensure_ascii=False, indent=2)


@mcp.tool()
def gpu_status(hosts: list[str] | None = None) -> str:
    """ローカルPCおよび指定SSHホスト群のGPU状態（VRAM使用量/空き・使用率・温度）を並列取得します。"""
    targets = hosts if hosts else ["local"]
    _log(f"[TOOL] gpu_status: {targets}")

    def _probe(h: str) -> tuple[str, dict]:
        if h == "local":
            return h, v3.probe_local_gpu(_decode_bytes)
        return h, v3.probe_ssh_gpu(h, _decode_bytes)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, len(targets)))) as ex:
        nodes = dict(ex.map(_probe, targets))
    return json.dumps({"nodes": nodes}, ensure_ascii=False, indent=2)


@mcp.tool()
def enqueue_gpu_job(
    command: str,
    queue_name: str = "default_gpu",
    target: str = "local",
    working_dir: str = "",
    profile: str = "",
    after_job_id: str = "",
    slots: int = 1,
) -> str:
    """GPUジョブキューへジョブを投入します（スロット数=1で自動順番待ち、after_job_idでDAG依存実行、local/SSH両対応）。"""
    _log(f"[TOOL] enqueue_gpu_job (q={queue_name}, target={target}, after={after_job_id or '-'}): {command}")
    blocked = _check_blocked(command)
    if blocked:
        return json.dumps({"error": blocked}, ensure_ascii=False)
    res = gpu_queue.enqueue(
        command=command,
        queue_name=queue_name,
        target=target,
        working_dir=working_dir,
        profile=profile,
        after_job_id=after_job_id,
        slots=slots,
    )
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def gpu_queue_status(queue_name: str = "") -> str:
    """GPUジョブキューの状態（queued/running/completed/failed/dependency_failed）と出力一覧を返します。"""
    return json.dumps(gpu_queue.status(queue_name=queue_name), ensure_ascii=False)


@mcp.tool()
def cancel_gpu_job(job_id: str) -> str:
    """待機中または実行中のGPUキューのジョブをキャンセルします。"""
    _log(f"[TOOL] cancel_gpu_job: {job_id}")
    return json.dumps(gpu_queue.cancel(job_id), ensure_ascii=False)


# =============================================================================
# OAuth 2.1 Authorization Server (PKCE S256 + RFC 7591 DCR + Passcode Login)
# =============================================================================


def _get_or_create_password() -> str:
    if PASSWORD_FILE.is_file():
        pw = PASSWORD_FILE.read_text(encoding="utf-8").strip()
        if len(pw) >= 8:
            return pw
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
    pw = "-".join(groups)
    PASSWORD_FILE.write_text(pw + "\n", encoding="utf-8")
    return pw


class OAuthStore:
    def __init__(self, state_path: Path, passcode: str):
        self.state_path = state_path
        self.passcode = passcode
        self.lock = threading.Lock()
        self.clients: dict[str, dict] = {}
        self.access_tokens: dict[str, dict] = {}
        self.refresh_tokens: dict[str, dict] = {}
        self.auth_codes: dict[str, dict] = {}
        self.csrf_tokens: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        if not self.state_path.is_file():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            self.clients = data.get("clients", {})
            self.access_tokens = data.get("access_tokens", {})
            self.refresh_tokens = data.get("refresh_tokens", {})
            self._prune_locked()
        except Exception as e:
            _log(f"[WARN] OAuth状態の読み込みに失敗しました: {e}")

    def _save_locked(self) -> None:
        payload = {
            "clients": self.clients,
            "access_tokens": self.access_tokens,
            "refresh_tokens": self.refresh_tokens,
        }
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def _prune_locked(self) -> None:
        now = time.time()
        self.access_tokens = {k: v for k, v in self.access_tokens.items() if v.get("exp", 0) > now}
        self.refresh_tokens = {k: v for k, v in self.refresh_tokens.items() if v.get("exp", 0) > now}
        self.auth_codes = {k: v for k, v in self.auth_codes.items() if v.get("exp", 0) > now}
        self.csrf_tokens = {k: v for k, v in self.csrf_tokens.items() if v > now}

    def register_client(self, body: dict) -> dict:
        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            raise ValueError("redirect_uris must be a non-empty list")

        auth_method = body.get("token_endpoint_auth_method", "none")
        client_id = "mcp_" + secrets.token_urlsafe(18)
        client_secret = secrets.token_urlsafe(32) if auth_method != "none" else None

        record = {
            "client_id": client_id,
            "client_name": str(body.get("client_name") or "MCP Client"),
            "redirect_uris": [str(u) for u in redirect_uris],
            "grant_types": body.get("grant_types", ["authorization_code", "refresh_token"]),
            "response_types": body.get("response_types", ["code"]),
            "token_endpoint_auth_method": auth_method,
            "client_id_issued_at": int(time.time()),
        }
        if client_secret:
            record["client_secret"] = client_secret
            record["client_secret_expires_at"] = 0

        with self.lock:
            self.clients[client_id] = record
            self._save_locked()
        _log(f"[OAUTH] Client registered: {record['client_name']} ({client_id})")
        return record

    def issue_csrf(self) -> str:
        tok = secrets.token_urlsafe(24)
        with self.lock:
            self._prune_locked()
            self.csrf_tokens[tok] = time.time() + 600
        return tok

    def consume_csrf(self, tok: str) -> bool:
        with self.lock:
            exp = self.csrf_tokens.pop(tok, 0)
        return exp > time.time()

    def verify_passcode(self, candidate: str) -> bool:
        return hmac.compare_digest(candidate.strip(), self.passcode)

    def create_auth_code(
        self,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        resource: str,
    ) -> str:
        code = secrets.token_urlsafe(32)
        with self.lock:
            self._prune_locked()
            self.auth_codes[code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method,
                "scope": scope,
                "resource": resource,
                "exp": time.time() + AUTH_CODE_TTL,
            }
        return code

    def exchange_code(
        self,
        code: str,
        client_id: str,
        client_secret: str | None,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict:
        with self.lock:
            self._prune_locked()
            entry = self.auth_codes.pop(code, None)
            if not entry:
                raise ValueError("invalid_grant: authorization code is invalid or expired")
            if entry["client_id"] != client_id:
                raise ValueError("invalid_grant: client_id mismatch")
            if entry["redirect_uri"] != redirect_uri:
                raise ValueError("invalid_grant: redirect_uri mismatch")

            client = self.clients.get(client_id)
            if not client:
                raise ValueError("invalid_client")
            if client.get("client_secret"):
                if not client_secret or not hmac.compare_digest(client_secret, client["client_secret"]):
                    raise ValueError("invalid_client: secret mismatch")

            if entry["code_challenge_method"] != "S256":
                raise ValueError("invalid_grant: unsupported code_challenge_method")
            digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
            computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(computed, entry["code_challenge"]):
                raise ValueError("invalid_grant: PKCE verification failed")

            return self._issue_tokens_locked(client_id, entry.get("scope", ""), entry.get("resource", ""))

    def refresh(self, refresh_token: str, client_id: str | None, client_secret: str | None) -> dict:
        with self.lock:
            self._prune_locked()
            entry = self.refresh_tokens.pop(refresh_token, None)
            if not entry:
                raise ValueError("invalid_grant: refresh_token is invalid or expired")
            cid = entry["client_id"]
            if client_id and client_id != cid:
                raise ValueError("invalid_grant: client_id mismatch")
            client = self.clients.get(cid)
            if client and client.get("client_secret"):
                if not client_secret or not hmac.compare_digest(client_secret, client["client_secret"]):
                    raise ValueError("invalid_client: secret mismatch")
            return self._issue_tokens_locked(cid, entry.get("scope", ""), entry.get("resource", ""))

    def _issue_tokens_locked(self, client_id: str, scope: str, resource: str) -> dict:
        now = time.time()
        access = "mcp_at_" + secrets.token_urlsafe(36)
        refresh = "mcp_rt_" + secrets.token_urlsafe(36)
        self.access_tokens[access] = {
            "client_id": client_id,
            "scope": scope,
            "resource": resource,
            "exp": now + ACCESS_TOKEN_TTL,
        }
        self.refresh_tokens[refresh] = {
            "client_id": client_id,
            "scope": scope,
            "resource": resource,
            "exp": now + REFRESH_TOKEN_TTL,
        }
        self._save_locked()
        _log(f"[OAUTH] Issued access_token for {client_id}")
        resp = {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": refresh,
        }
        if scope:
            resp["scope"] = scope
        return resp

    def verify_bearer(self, token: str) -> bool:
        with self.lock:
            entry = self.access_tokens.get(token)
            if not entry:
                return False
            if entry.get("exp", 0) <= time.time():
                self.access_tokens.pop(token, None)
                self._save_locked()
                return False
            return True


def _public_origin(request: Request, fallback_origin: str) -> str:
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    proto = request.headers.get("x-forwarded-proto")
    if host:
        if not proto:
            proto = "http" if host.startswith(("127.0.0.1", "localhost")) else "https"
        return f"{proto}://{host}".rstrip("/")
    return fallback_origin.rstrip("/")


def _append_query(url: str, params: dict[str, str]) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.update({k: v for k, v in params.items() if v is not None and v != ""})
    return urlunparse(parsed._replace(query=urlencode(query)))


def _render_login_html(
    client_name: str,
    hostname: str,
    csrf_token: str,
    form_fields: dict[str, str],
    error_msg: str = "",
) -> str:
    hidden = "\n".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
        for k, v in form_fields.items()
    )
    err_html = f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Windows PC MCP 認証</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0;
          display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px;
           width: 100%; max-width: 400px; box-shadow: 0 12px 32px rgba(0,0,0,0.4); }}
  h1 {{ font-size: 1.25rem; margin: 0 0 8px; }}
  p {{ font-size: 0.9rem; color: #94a3b8; margin: 0 0 18px; line-height: 1.5; }}
  .meta {{ background: #0f172a; border-radius: 8px; padding: 10px 12px; font-size: 0.85rem; margin-bottom: 18px; }}
  .meta div {{ margin: 3px 0; }}
  label {{ display: block; font-size: 0.85rem; margin-bottom: 6px; color: #cbd5e1; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px;
                          border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; }}
  button {{ width: 100%; margin-top: 16px; padding: 11px; border: 0; border-radius: 8px;
            background: #3b82f6; color: #fff; font-size: 0.95rem; font-weight: 600; cursor: pointer; }}
  button:hover {{ background: #2563eb; }}
  .err {{ background: #7f1d1d; color: #fecaca; padding: 10px; border-radius: 8px;
          font-size: 0.85rem; margin-bottom: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Windows PC MCP 接続承認</h1>
    <p>このPCのコマンド・ファイル操作へのアクセスを許可するには、PC画面に表示されているパスコードを入力してください。</p>
    <div class="meta">
      <div><strong>接続元:</strong> {html.escape(client_name)}</div>
      <div><strong>対象PC:</strong> {html.escape(hostname)}</div>
    </div>
    {err_html}
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
      {hidden}
      <label for="passcode">パスコード (.mcp_password)</label>
      <input id="passcode" name="passcode" type="password" autocomplete="current-password" required autofocus>
      <button type="submit">承認して接続</button>
    </form>
  </div>
</body>
</html>"""


def _build_oauth_routes(store: OAuthStore, fallback_origin: str) -> Starlette:
    async def protected_resource_metadata(request: Request):
        origin = _public_origin(request, fallback_origin)
        return JSONResponse(
            {
                "resource": f"{origin}/mcp",
                "authorization_servers": [origin],
                "bearer_methods_supported": ["header"],
            }
        )

    async def auth_server_metadata(request: Request):
        origin = _public_origin(request, fallback_origin)
        return JSONResponse(
            {
                "issuer": origin,
                "authorization_endpoint": f"{origin}/oauth/authorize",
                "token_endpoint": f"{origin}/oauth/token",
                "registration_endpoint": f"{origin}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            }
        )

    async def register_endpoint(request: Request):
        try:
            body = await request.json()
            record = store.register_client(body)
            return JSONResponse(record, status_code=201)
        except Exception as e:
            return JSONResponse({"error": "invalid_client_metadata", "error_description": str(e)}, status_code=400)

    async def authorize_endpoint(request: Request):
        if request.method == "GET":
            params = dict(request.query_params)
        else:
            form = await request.form()
            params = {k: str(v) for k, v in form.items()}

        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        response_type = params.get("response_type", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        state = params.get("state", "")
        scope = params.get("scope", "")
        resource = params.get("resource", "")

        client = store.clients.get(client_id)
        if not client:
            return HTMLResponse("<h3>Invalid client_id</h3>", status_code=400)
        if redirect_uri not in client.get("redirect_uris", []):
            return HTMLResponse("<h3>Invalid redirect_uri</h3>", status_code=400)
        if response_type != "code":
            return RedirectResponse(_append_query(redirect_uri, {"error": "unsupported_response_type", "state": state}), 302)
        if not code_challenge or code_challenge_method != "S256":
            return RedirectResponse(_append_query(redirect_uri, {"error": "invalid_request", "state": state}), 302)

        fields = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": response_type,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "state": state,
            "scope": scope,
            "resource": resource,
        }

        if request.method == "GET":
            csrf = store.issue_csrf()
            return HTMLResponse(_render_login_html(client["client_name"], platform.node(), csrf, fields))

        csrf_in = params.get("csrf_token", "")
        passcode_in = params.get("passcode", "")
        if not store.consume_csrf(csrf_in):
            csrf = store.issue_csrf()
            return HTMLResponse(
                _render_login_html(client["client_name"], platform.node(), csrf, fields, "セッション期限切れです。もう一度入力してください。"),
                status_code=400,
            )
        if not store.verify_passcode(passcode_in):
            _log(f"[OAUTH] Failed passcode attempt for {client_id}")
            csrf = store.issue_csrf()
            return HTMLResponse(
                _render_login_html(client["client_name"], platform.node(), csrf, fields, "パスコードが一致しません。"),
                status_code=401,
            )

        code = store.create_auth_code(client_id, redirect_uri, code_challenge, code_challenge_method, scope, resource)
        _log(f"[OAUTH] Authorized {client['client_name']} ({client_id})")
        target = _append_query(redirect_uri, {"code": code, "state": state})
        return RedirectResponse(target, status_code=302)

    async def token_endpoint(request: Request):
        ctype = request.headers.get("content-type", "")
        if "application/json" in ctype:
            data = await request.json()
        else:
            form = await request.form()
            data = {k: str(v) for k, v in form.items()}

        client_id = data.get("client_id", "")
        client_secret = data.get("client_secret")

        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                b_id, b_sec = raw.split(":", 1)
                client_id = client_id or b_id
                client_secret = client_secret or b_sec
            except Exception:
                pass

        grant_type = data.get("grant_type", "")
        try:
            if grant_type == "authorization_code":
                payload = store.exchange_code(
                    code=data.get("code", ""),
                    client_id=client_id,
                    client_secret=client_secret,
                    redirect_uri=data.get("redirect_uri", ""),
                    code_verifier=data.get("code_verifier", ""),
                )
            elif grant_type == "refresh_token":
                payload = store.refresh(
                    refresh_token=data.get("refresh_token", ""),
                    client_id=client_id or None,
                    client_secret=client_secret,
                )
            else:
                return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
        except ValueError as e:
            err = str(e).split(":", 1)[0]
            return JSONResponse({"error": err, "error_description": str(e)}, status_code=400)

        return JSONResponse(payload, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    return Starlette(
        routes=[
            Route("/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource/mcp", protected_resource_metadata, methods=["GET"]),
            Route("/.well-known/oauth-authorization-server", auth_server_metadata, methods=["GET"]),
            Route("/.well-known/openid-configuration", auth_server_metadata, methods=["GET"]),
            Route("/oauth/register", register_endpoint, methods=["POST"]),
            Route("/oauth/authorize", authorize_endpoint, methods=["GET", "POST"]),
            Route("/oauth/token", token_endpoint, methods=["POST"]),
        ]
    )


class OAuthProtectedMCPApp:
    def __init__(self, oauth_app, mcp_app, store: OAuthStore, fallback_origin: str):
        self.oauth_app = oauth_app
        self.mcp_app = mcp_app
        self.store = store
        self.fallback_origin = fallback_origin.rstrip("/")

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self.mcp_app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path.startswith("/.well-known/") or path.startswith("/oauth/"):
            await self.oauth_app(scope, receive, send)
            return

        if path == "/mcp" or path.startswith("/mcp/"):
            headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
            auth = headers.get("authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not token or not self.store.verify_bearer(token):
                host = headers.get("x-forwarded-host") or headers.get("host")
                proto = headers.get("x-forwarded-proto")
                if host:
                    if not proto:
                        proto = "http" if host.startswith(("127.0.0.1", "localhost")) else "https"
                    origin = f"{proto}://{host}".rstrip("/")
                else:
                    origin = self.fallback_origin
                resp = JSONResponse(
                    {"error": "unauthorized", "error_description": "Bearer token required"},
                    status_code=401,
                    headers={
                        "WWW-Authenticate": (
                            f'Bearer realm="Windows-PC-MCP", '
                            f'resource_metadata="{origin}/.well-known/oauth-protected-resource"'
                        )
                    },
                )
                await resp(scope, receive, send)
                return

            await self.mcp_app(scope, receive, send)
            return

        resp = JSONResponse({"error": "not_found"}, status_code=404)
        await resp(scope, receive, send)


# =============================================================================
# Tailscale & Startup
# =============================================================================


def _get_tailscale_dns_name() -> str | None:
    try:
        out = subprocess.check_output(
            [TAILSCALE_BIN, "status", "--json"],
            stderr=subprocess.STDOUT,
            timeout=10,
        )
        data = json.loads(_decode_bytes(out))
        dns = data.get("Self", {}).get("DNSName", "")
        return dns.rstrip(".") if dns else None
    except Exception as e:
        _log(f"[WARN] Tailscale DNS名の取得に失敗しました: {e}")
        return None


def _start_tailscale_funnel() -> bool:
    _log(f"Tailscale Funnel を起動中 (localhost:{PORT} -> HTTPS:443)...")
    try:
        proc = subprocess.run([TAILSCALE_BIN, "funnel", "--bg", str(PORT)], timeout=30)
        if proc.returncode == 0:
            _log("Tailscale Funnel が有効になりました。")
            return True
        return False
    except Exception as e:
        _log(f"[WARN] Tailscale Funnel 起動エラー: {e}")
        return False


def _stop_tailscale_funnel() -> None:
    try:
        subprocess.run([TAILSCALE_BIN, "funnel", "--https=443", "off"], capture_output=True, timeout=10)
    except Exception:
        pass


def _copy_to_clipboard(text: str) -> bool:
    if os.name != "nt":
        return False
    try:
        subprocess.run(["clip"], input=text.encode("utf-8"), check=True)
        return True
    except Exception:
        return False


def build_app(fallback_origin: str, store: OAuthStore) -> OAuthProtectedMCPApp:
    sig = inspect.signature(mcp.http_app)
    kwargs = {"path": "/mcp"}
    if "stateless_http" in sig.parameters:
        kwargs["stateless_http"] = True
    if "json_response" in sig.parameters:
        kwargs["json_response"] = True
    mcp_app = mcp.http_app(**kwargs)
    oauth_app = _build_oauth_routes(store, fallback_origin)
    return OAuthProtectedMCPApp(oauth_app, mcp_app, store, fallback_origin)


def main() -> None:
    passcode = _get_or_create_password()
    store = OAuthStore(OAUTH_STATE_FILE, passcode)

    dns_name = _get_tailscale_dns_name()
    fallback_origin = f"https://{dns_name}" if dns_name else f"http://127.0.0.1:{PORT}"

    funnel_ok = _start_tailscale_funnel()
    atexit.register(_stop_tailscale_funnel)

    global _TUI_ACTIVE
    public_url = f"https://{dns_name}/mcp" if dns_name else f"http://127.0.0.1:{PORT}/mcp"
    copied = _copy_to_clipboard(public_url) if dns_name else False

    def _collect_dashboard_state() -> dict:
        with shell_pool.lock:
            shells = [(k, "ALIVE" if v.is_alive() else "DEAD") for k, v in shell_pool.sessions.items()]
        with ssh_pool.lock:
            ssh_s = [(k, "ALIVE" if v.is_alive() else "DEAD") for k, v in ssh_pool.sessions.items()]
        with store.lock:
            tok_cnt = len(store.access_tokens)
        prof_cnt = len(profile_store.list_all())
        jobs = []
        for j in job_manager.list_all():
            jobs.append({"id": j["job_id"], "target": "local", "status": j["status"], "elapsed": j["elapsed_sec"], "cmd": j["command"]})
        for j in gpu_queue.status().get("jobs", []):
            jobs.append({"id": j["job_id"], "target": j["target"], "status": j["status"], "elapsed": j["elapsed_sec"], "cmd": j["command"]})
        return {"shells": shells, "ssh_sessions": ssh_s, "oauth_tokens": tok_cnt, "profiles": prof_cnt, "jobs": jobs}

    use_tui = sys.stdout.isatty() and os.environ.get("MCP_NO_TUI", "0") != "1"
    dashboard = None
    if use_tui:
        _TUI_ACTIVE = True
        dashboard = tui.MCPDashboard(
            activity=activity_ring,
            public_url=public_url,
            passcode=passcode,
            is_admin=_is_admin(),
            funnel_ok=funnel_ok,
            copied=copied,
            get_state_fn=_collect_dashboard_state,
        )
        dashboard.start()
    else:
        print(f"Windows PC MCP v3 | URL: {public_url} | Passcode: {passcode}", flush=True)

    def _handle_signal(signum, frame):
        if dashboard:
            dashboard.stop()
        shell_pool.close_all()
        ssh_pool.close_all()
        job_manager.cancel_all()
        gpu_queue.shutdown()
        _stop_tailscale_funnel()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    app = build_app(fallback_origin, store)
    try:
        uvicorn.run(
            app,
            host="127.0.0.1",
            port=PORT,
            log_level="critical" if use_tui else "warning",
            access_log=not use_tui,
        )
    finally:
        if dashboard:
            dashboard.stop()


if __name__ == "__main__":
    main()
