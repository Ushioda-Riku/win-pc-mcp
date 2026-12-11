"""v3 Extensions for Windows PC MCP:
1. DSH-inspired Environment Profiles (.mcp_profiles.json)
2. Persistent SSH Session Pool + PDSH/DSH multi-host fan-out + ~/.ssh/config discovery
3. GPU-Aware Multi-Host Job Queue & DAG Scheduler (jobd / Pueue pattern)
"""

from __future__ import annotations

import atexit
import base64
import concurrent.futures
import datetime
import json
import os
import queue
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path


# =============================================================================
# 0. Optional 1-RTT Multiplexed Fast-Path (configured via env vars)
# =============================================================================

_gpgpu_bin_env = os.environ.get("WIN_MCP_GPGPU_BIN", "").strip()
GPGPU_BIN = Path(_gpgpu_bin_env) if _gpgpu_bin_env else Path("")
try:
    GPGPU_DAEMON_PORTS = json.loads(os.environ.get("WIN_MCP_GPGPU_DAEMON_PORTS", "{}"))
except Exception:
    GPGPU_DAEMON_PORTS = {}


def gpgpu_mux_available(host: str) -> bool:
    """Return True if gpgpu.exe exists and the warm daemon for `host` is listening on localhost."""
    port = GPGPU_DAEMON_PORTS.get(host.strip())
    if not port or not GPGPU_BIN.is_file():
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.05):
            return True
    except OSError:
        return False


def build_gpgpu_exec_args(host: str, command: str) -> list[str] | None:
    """Return gpgpu.exe exec command args when warm 1-RTT daemon is active, else None."""
    clean_host = host.strip()
    if gpgpu_mux_available(clean_host):
        return [str(GPGPU_BIN), "exec", clean_host, command]
    return None


def gpgpu_run_subcmd(args: list[str], decode_fn, timeout: int = 120) -> str:
    if not GPGPU_BIN.is_file():
        return f"ERROR: {GPGPU_BIN} が見つかりません。"
    try:
        proc = subprocess.run(
            [str(GPGPU_BIN), *args],
            capture_output=True,
            timeout=max(1, min(timeout, 600)),
        )
        out = decode_fn(proc.stdout).strip()
        err = decode_fn(proc.stderr).strip()
        if proc.returncode != 0:
            return f"exit_code: {proc.returncode}\n--- stdout ---\n{out}\n--- stderr ---\n{err}"
        return out or "(no output)"
    except subprocess.TimeoutExpired:
        return f"ERROR: gpgpu.exe コマンドがタイムアウトしました ({timeout}秒)"
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


# =============================================================================
# 1. DSH-Inspired Environment Profiles
# =============================================================================


class ProfileStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.profiles: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self.profiles = data
        except Exception:
            self.profiles = {}

    def _save_locked(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(json.dumps(self.profiles, ensure_ascii=False, indent=2).encode("utf-8"))
        os.replace(tmp, self.path)

    def save(
        self,
        name: str,
        target: str = "local",
        working_dir: str = "",
        env: dict[str, str] | None = None,
        init_commands: list[str] | None = None,
    ) -> dict:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("profile name must not be empty")
        rec = {
            "name": clean_name,
            "target": target.strip() or "local",
            "working_dir": working_dir.strip(),
            "env": {str(k): str(v) for k, v in (env or {}).items()},
            "init_commands": [str(c) for c in (init_commands or []) if str(c).strip()],
            "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        }
        with self.lock:
            self.profiles[clean_name] = rec
            self._save_locked()
        return rec

    def get(self, name: str) -> dict | None:
        with self.lock:
            rec = self.profiles.get(name.strip())
            return dict(rec) if rec else None

    def list_all(self) -> dict[str, dict]:
        with self.lock:
            return {k: dict(v) for k, v in self.profiles.items()}

    def delete(self, name: str) -> bool:
        with self.lock:
            existed = self.profiles.pop(name.strip(), None) is not None
            if existed:
                self._save_locked()
            return existed


def build_powershell_profile_prelude(prof: dict) -> str:
    stmts: list[str] = []
    for k, v in (prof.get("env") or {}).items():
        esc_v = v.replace("'", "''")
        stmts.append(f"$env:{k} = '{esc_v}'")
    wd = (prof.get("working_dir") or "").strip()
    if wd:
        esc_wd = wd.replace("'", "''")
        stmts.append(f"Set-Location '{esc_wd}'")
    for cmd in prof.get("init_commands") or []:
        stmts.append(cmd)
    return "; ".join(stmts)


def build_posix_profile_prelude(prof: dict) -> str:
    stmts: list[str] = []
    for k, v in (prof.get("env") or {}).items():
        esc_v = v.replace("'", "'\"'\"'")
        stmts.append(f"export {k}='{esc_v}'")
    wd = (prof.get("working_dir") or "").strip()
    if wd:
        esc_wd = wd.replace("'", "'\"'\"'")
        stmts.append(f"cd '{esc_wd}'")
    for cmd in prof.get("init_commands") or []:
        stmts.append(cmd)
    return " && ".join(stmts)


# =============================================================================
# 2. SSH Config Discovery + Persistent SSH Session Pool
# =============================================================================


def parse_ssh_config_hosts() -> list[str]:
    cfg = Path.home() / ".ssh" / "config"
    if not cfg.is_file():
        return []
    hosts: list[str] = []
    seen: set[str] = set()
    try:
        for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"(?i)^Host\s+(.+)$", s)
            if not m:
                continue
            for token in m.group(1).split():
                if "*" in token or "?" in token or token.startswith("!"):
                    continue
                if token not in seen:
                    seen.add(token)
                    hosts.append(token)
    except Exception:
        pass
    return hosts


class PersistentSSHSession:
    def __init__(self, host: str, session_id: str, decode_fn, kill_fn, compress_fn):
        self.host = host
        self.session_id = session_id
        self._decode = decode_fn
        self._kill = kill_fn
        self._compress = compress_fn
        self.lock = threading.Lock()
        self.last_used = time.time()
        self.initialized_profile: str | None = None
        self._q: queue.Queue[str | None] = queue.Queue()

        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            raise RuntimeError("OpenSSH クライアント (ssh) が見つかりません")
        self.proc = subprocess.Popen(
            [
                ssh_bin,
                "-T",
                "-e", "none",
                "-o", "BatchMode=yes",
                "-o", "IdentitiesOnly=yes",
                "-o", "ConnectTimeout=10",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=3",
                "-o", "TCPKeepAlive=yes",
                "-o", "Compression=no",
                "-o", "IPQoS=throughput",
                "-o", "StrictHostKeyChecking=accept-new",
                host,
                "sh",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        threading.Thread(target=self._read_loop, daemon=True).start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                self._q.put(self._decode(raw).rstrip("\r\n"))
        finally:
            self._q.put(None)

    def is_alive(self) -> bool:
        return self.proc.poll() is None

    def execute(self, command: str, timeout: int = 60) -> str:
        with self.lock:
            self.last_used = time.time()
            if not self.is_alive():
                raise RuntimeError(f"SSH session ({self.host}:{self.session_id}) terminated")
            sentinel = f"__MCP_SSH_DONE_{secrets.token_hex(8)}__"
            while not self._q.empty():
                try:
                    self._q.get_nowait()
                except queue.Empty:
                    break

            b64 = base64.b64encode(command.encode("utf-8")).decode("ascii")
            # Execute in the current shell context via eval so cd/export/conda persist
            line = (
                f'eval "$(printf %s "{b64}" | base64 -d)" 2>&1; '
                f'__rc=$?; printf "\\n{sentinel}:%s\\n" "$__rc"\n'
            )
            assert self.proc.stdin is not None
            self.proc.stdin.write(line.encode("utf-8"))
            self.proc.stdin.flush()

            lines: list[str] = []
            deadline = time.time() + max(1, min(timeout, 600))
            exit_code = 0
            while True:
                rem = deadline - time.time()
                if rem <= 0:
                    return f"ERROR: SSHセッション '{self.host}:{self.session_id}' がタイムアウトしました ({timeout}秒)"
                try:
                    item = self._q.get(timeout=min(rem, 0.25))
                except queue.Empty:
                    if not self.is_alive():
                        return f"ERROR: SSH接続 '{self.host}' が切断されました"
                    continue
                if item is None:
                    return f"ERROR: SSH接続 '{self.host}' の出力ストリームが閉じられました"
                if item.startswith(sentinel + ":"):
                    try:
                        exit_code = int(item.split(":", 1)[1].strip() or "0")
                    except ValueError:
                        exit_code = 0
                    break
                lines.append(item)

            body = "\n".join(lines).strip()
            raw = f"host: {self.host}\nsession_id: {self.session_id}\nexit_code: {exit_code}\n--- output ---\n{body or '(no output)'}"
            return self._compress(raw)

    def close(self) -> None:
        if self.is_alive():
            self._kill(self.proc.pid)


class SSHSessionPool:
    def __init__(self, decode_fn, kill_fn, compress_fn, max_sessions: int = 8, idle_ttl: int = 1800):
        self._decode = decode_fn
        self._kill = kill_fn
        self._compress = compress_fn
        self.max_sessions = max_sessions
        self.idle_ttl = idle_ttl
        self.lock = threading.Lock()
        self.sessions: dict[str, PersistentSSHSession] = {}

    def get_or_create(self, host: str, session_id: str) -> PersistentSSHSession:
        key = f"{host}::{session_id}"
        with self.lock:
            s = self.sessions.get(key)
            if s and s.is_alive():
                return s
            if s:
                self.sessions.pop(key, None)
            now = time.time()
            dead = [k for k, v in self.sessions.items() if (not v.is_alive()) or (now - v.last_used > self.idle_ttl)]
            for k in dead:
                self.sessions.pop(k).close()
            while len(self.sessions) >= self.max_sessions:
                oldest = min(self.sessions.items(), key=lambda kv: kv[1].last_used)[0]
                self.sessions.pop(oldest).close()
            s = PersistentSSHSession(host, session_id, self._decode, self._kill, self._compress)
            self.sessions[key] = s
            return s

    def close(self, host: str, session_id: str) -> bool:
        key = f"{host}::{session_id}"
        with self.lock:
            s = self.sessions.pop(key, None)
        if s:
            s.close()
            return True
        return False

    def close_all(self) -> None:
        with self.lock:
            vals = list(self.sessions.values())
            self.sessions.clear()
        for s in vals:
            s.close()


# =============================================================================
# 3. GPU Status Probing + GPU-Aware Queue & DAG Scheduler (jobd / Pueue pattern)
# =============================================================================


def probe_local_gpu(decode_fn) -> dict:
    # Try nvidia-smi first
    if shutil.which("nvidia-smi"):
        try:
            out = subprocess.check_output(
                [
                    "nvidia-smi",
                    "--query-gpu=index,name,memory.used,memory.total,utilization.gpu,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                stderr=subprocess.STDOUT,
                timeout=8,
            )
            gpus = []
            for ln in decode_fn(out).splitlines():
                parts = [x.strip() for x in ln.split(",")]
                if len(parts) >= 6:
                    def _num(s):
                        try:
                            return int(round(float(s)))
                        except Exception:
                            return None
                    used, total = _num(parts[2]), _num(parts[3])
                    gpus.append(
                        {
                            "index": _num(parts[0]),
                            "name": parts[1],
                            "vram_used_mb": used,
                            "vram_total_mb": total,
                            "vram_free_mb": (total - used) if (used is not None and total is not None) else None,
                            "util_pct": _num(parts[4]),
                            "temp_c": _num(parts[5]),
                        }
                    )
            return {"backend": "nvidia-smi", "gpus": gpus}
        except Exception as e:
            return {"backend": "nvidia-smi", "error": str(e), "gpus": []}

    # Fallback: Windows CIM VideoController
    try:
        pwsh = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
        cmd = (
            "Get-CimInstance Win32_VideoController | "
            "Select-Object Name, AdapterRAM, DriverVersion, Status | ConvertTo-Json -Compress"
        )
        out = subprocess.check_output([pwsh, "-NoProfile", "-Command", cmd], stderr=subprocess.STDOUT, timeout=10)
        parsed = json.loads(decode_fn(out) or "[]")
        if isinstance(parsed, dict):
            parsed = [parsed]
        gpus = [
            {
                "index": i,
                "name": g.get("Name"),
                "adapter_ram_mb": round((g.get("AdapterRAM") or 0) / (1024 * 1024)),
                "driver": g.get("DriverVersion"),
                "status": g.get("Status"),
            }
            for i, g in enumerate(parsed)
        ]
        return {"backend": "windows-cim", "gpus": gpus}
    except Exception as e:
        return {"backend": "windows-cim", "error": str(e), "gpus": []}


def probe_ssh_gpu(host: str, decode_fn) -> dict:
    remote_cmd = (
        "if command -v nvidia-smi >/dev/null 2>&1; then "
        "echo BACKEND=nvidia; nvidia-smi --query-gpu=index,name,memory.used,memory.total,utilization.gpu,temperature.gpu --format=csv,noheader,nounits; "
        "elif command -v rocm-smi >/dev/null 2>&1; then "
        "echo BACKEND=rocm; rocm-smi --showmeminfo vram --showuse --csv; "
        "else echo BACKEND=none; fi"
    )
    fast_args = build_gpgpu_exec_args(host, remote_cmd)
    if fast_args:
        cmd_args = fast_args
    else:
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            return {"error": "ssh not found", "gpus": []}
        cmd_args = [ssh_bin, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new", host, remote_cmd]
    try:
        proc = subprocess.run(
            cmd_args,
            capture_output=True,
            timeout=15,
        )
        text = decode_fn(proc.stdout).strip()
        if proc.returncode != 0 and not text:
            return {"error": decode_fn(proc.stderr).strip() or f"ssh exit {proc.returncode}", "gpus": []}
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if lines and lines[0] == "BACKEND=nvidia":
            gpus = []
            for ln in lines[1:]:
                parts = [x.strip() for x in ln.split(",")]
                if len(parts) >= 6:
                    def _num(s):
                        try:
                            return int(round(float(s)))
                        except Exception:
                            return None
                    used, total = _num(parts[2]), _num(parts[3])
                    gpus.append(
                        {
                            "index": _num(parts[0]),
                            "name": parts[1],
                            "vram_used_mb": used,
                            "vram_total_mb": total,
                            "vram_free_mb": (total - used) if (used is not None and total is not None) else None,
                            "util_pct": _num(parts[4]),
                            "temp_c": _num(parts[5]),
                        }
                    )
            return {"backend": "nvidia-smi", "gpus": gpus}
        return {"backend": lines[0] if lines else "unknown", "raw": "\n".join(lines[1:]), "gpus": []}
    except Exception as e:
        return {"error": str(e), "gpus": []}


class GPUQueueJob:
    def __init__(
        self,
        job_id: str,
        queue_name: str,
        target: str,
        command: str,
        working_dir: str,
        profile: str,
        after_job_id: str,
    ):
        self.job_id = job_id
        self.queue_name = queue_name
        self.target = target
        self.command = command
        self.working_dir = working_dir
        self.profile = profile
        self.after_job_id = after_job_id
        self.status = "queued"  # queued | running | completed | failed | cancelled | dependency_failed
        self.exit_code: int | None = None
        self.enqueued_at = time.time()
        self.started_at: float | None = None
        self.finished_at: float | None = None
        self.proc: subprocess.Popen | None = None
        self.chunks: list[str] = []
        self.lock = threading.Lock()


class GPUJobQueue:
    """Per-queue concurrency-limited scheduler with DAG dependency chaining."""

    def __init__(self, state_path: Path, profile_store: ProfileStore, build_shell_fn, decode_fn, kill_fn, compress_fn):
        self.state_path = state_path
        self.profile_store = profile_store
        self._build_shell = build_shell_fn
        self._decode = decode_fn
        self._kill = kill_fn
        self._compress = compress_fn
        self.lock = threading.Lock()
        self.jobs: dict[str, GPUQueueJob] = {}
        self.queue_slots: dict[str, int] = {}
        self._wakeup = threading.Event()
        self._stop = False
        threading.Thread(target=self._scheduler_loop, daemon=True).start()

    def enqueue(
        self,
        command: str,
        queue_name: str = "default_gpu",
        target: str = "local",
        working_dir: str = "",
        profile: str = "",
        after_job_id: str = "",
        slots: int = 1,
    ) -> dict:
        jid = f"gq_{secrets.token_hex(6)}"
        job = GPUQueueJob(
            job_id=jid,
            queue_name=queue_name.strip() or "default_gpu",
            target=target.strip() or "local",
            command=command,
            working_dir=working_dir.strip(),
            profile=profile.strip(),
            after_job_id=after_job_id.strip(),
        )
        with self.lock:
            self.queue_slots[job.queue_name] = max(1, min(slots, 8))
            self.jobs[jid] = job
            self._persist_locked()
        self._wakeup.set()
        return {
            "job_id": jid,
            "queue_name": job.queue_name,
            "target": job.target,
            "status": job.status,
            "after_job_id": job.after_job_id or None,
        }

    def _persist_locked(self) -> None:
        try:
            snap = [
                {
                    "job_id": j.job_id,
                    "queue_name": j.queue_name,
                    "target": j.target,
                    "status": j.status,
                    "exit_code": j.exit_code,
                    "after_job_id": j.after_job_id or None,
                    "command": j.command[:120],
                }
                for j in list(self.jobs.values())[-100:]
            ]
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_bytes(json.dumps(snap, ensure_ascii=False, indent=2).encode("utf-8"))
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    def _scheduler_loop(self) -> None:
        while not self._stop:
            self._wakeup.wait(timeout=0.15)
            self._wakeup.clear()
            to_launch: list[GPUQueueJob] = []
            with self.lock:
                # Count currently running jobs per queue
                running_per_q: dict[str, int] = {}
                for j in self.jobs.values():
                    if j.status == "running":
                        running_per_q[j.queue_name] = running_per_q.get(j.queue_name, 0) + 1

                for j in sorted(self.jobs.values(), key=lambda x: x.enqueued_at):
                    if j.status != "queued":
                        continue
                    # Check DAG dependency
                    if j.after_job_id:
                        dep = self.jobs.get(j.after_job_id)
                        if not dep or dep.status in ("failed", "cancelled", "dependency_failed"):
                            j.status = "dependency_failed"
                            j.finished_at = time.time()
                            continue
                        if dep.status != "completed":
                            continue  # still waiting for upstream

                    cap = self.queue_slots.get(j.queue_name, 1)
                    cur = running_per_q.get(j.queue_name, 0)
                    if cur < cap:
                        j.status = "running"
                        j.started_at = time.time()
                        running_per_q[j.queue_name] = cur + 1
                        to_launch.append(j)
                self._persist_locked()

            for job in to_launch:
                threading.Thread(target=self._run_job, args=(job,), daemon=True).start()

    def _run_job(self, job: GPUQueueJob) -> None:
        prof = self.profile_store.get(job.profile) if job.profile else None
        cmd = job.command
        cwd = job.working_dir or (prof.get("working_dir", "") if prof else "")
        target = job.target
        if prof and target == "local" and prof.get("target") and prof["target"] != "local":
            target = prof["target"]

        try:
            if target == "local":
                if prof:
                    pre = build_powershell_profile_prelude(prof)
                    if pre:
                        cmd = f"{pre}; {cmd}"
                args = self._build_shell(cmd, "powershell")
                proc = subprocess.Popen(
                    args,
                    cwd=cwd or None,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                )
            else:
                if prof:
                    pre = build_posix_profile_prelude(prof)
                    if pre:
                        cmd = f"{pre} && {cmd}"
                elif cwd:
                    esc = cwd.replace("'", "'\"'\"'")
                    cmd = f"cd '{esc}' && {cmd}"
                fast_args = build_gpgpu_exec_args(target, cmd)
                if fast_args:
                    proc_args = fast_args
                else:
                    ssh_bin = shutil.which("ssh")
                    if not ssh_bin:
                        raise RuntimeError("ssh not found")
                    proc_args = [
                        ssh_bin,
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=10",
                        "-o", "StrictHostKeyChecking=accept-new",
                        target,
                        cmd,
                    ]
                proc = subprocess.Popen(
                    proc_args,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                )

            with job.lock:
                job.proc = proc
            assert proc.stdout is not None
            for raw in iter(proc.stdout.readline, b""):
                text = self._decode(raw)
                with job.lock:
                    job.chunks.append(text)
            rc = proc.wait()
            with self.lock:
                with job.lock:
                    job.exit_code = rc
                    job.finished_at = time.time()
                    if job.status != "cancelled":
                        job.status = "completed" if rc == 0 else "failed"
                self._persist_locked()
        except Exception as e:
            with self.lock:
                with job.lock:
                    job.chunks.append(f"ERROR: {type(e).__name__}: {e}\n")
                    job.exit_code = -1
                    job.finished_at = time.time()
                    if job.status != "cancelled":
                        job.status = "failed"
                self._persist_locked()
        finally:
            self._wakeup.set()

    def status(self, queue_name: str = "") -> dict:
        with self.lock:
            recs = list(self.jobs.values())
        if queue_name.strip():
            recs = [r for r in recs if r.queue_name == queue_name.strip()]
        out = []
        for j in sorted(recs, key=lambda x: x.enqueued_at):
            with j.lock:
                full = "".join(j.chunks)
                elapsed = (
                    round((j.finished_at or time.time()) - j.started_at, 2)
                    if j.started_at
                    else 0.0
                )
                out.append(
                    {
                        "job_id": j.job_id,
                        "queue_name": j.queue_name,
                        "target": j.target,
                        "status": j.status,
                        "exit_code": j.exit_code,
                        "after_job_id": j.after_job_id or None,
                        "elapsed_sec": elapsed,
                        "command": j.command[:100],
                        "output": self._compress(full, max_chars=4000),
                    }
                )
        return {"jobs": out}

    def cancel(self, job_id: str) -> dict:
        pid = None
        with self.lock:
            j = self.jobs.get(job_id)
            if not j:
                return {"error": f"job_id が見つかりません: {job_id}"}
            with j.lock:
                if j.status in ("queued", "running"):
                    j.status = "cancelled"
                    j.finished_at = time.time()
                    if j.proc and j.proc.poll() is None:
                        pid = j.proc.pid
            self._persist_locked()
        if pid is not None:
            self._kill(pid)
        self._wakeup.set()
        return {"job_id": job_id, "status": "cancelled"}

    def shutdown(self) -> None:
        self._stop = True
        self._wakeup.set()
        with self.lock:
            active = [j.job_id for j in self.jobs.values() if j.status in ("queued", "running")]
        for jid in active:
            self.cancel(jid)
