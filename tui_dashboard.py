"""Rich Live TUI Dashboard for Windows PC MCP v3.

Replaces noisy scrolling logs with a clean, real-time terminal cockpit showing:
- Connection & OAuth 2.1 status banner (URL, passcode, uptime, Funnel state)
- Active persistent PowerShell & SSH sessions + profiles + disk/client stats
- Live GPU Queue & Async Jobs table with color-coded status badges
- Clean, structured recent activity feed (full history still goes to mcp_audit.log)
"""

from __future__ import annotations

import collections
import datetime
import shutil
import threading
import time
from pathlib import Path

from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


class ActivityRing:
    def __init__(self, maxlen: int = 100):
        self.lock = threading.Lock()
        self.events: collections.deque[tuple[str, str, str]] = collections.deque(maxlen=maxlen)
        self.tool_calls = 0

    def push(self, raw_msg: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        kind = "SYS"
        body = raw_msg
        for tag in ("TOOL", "OAUTH", "BLOCKED", "WARN"):
            prefix = f"[{tag}] "
            if raw_msg.startswith(prefix):
                kind = tag
                body = raw_msg[len(prefix) :]
                break
        with self.lock:
            if kind == "TOOL":
                self.tool_calls += 1
            self.events.append((ts, kind, body))

    def recent(self, n: int = 12) -> list[tuple[str, str, str]]:
        with self.lock:
            return list(self.events)[-n:]


class MCPDashboard:
    def __init__(
        self,
        activity: ActivityRing,
        public_url: str,
        passcode: str,
        is_admin: bool,
        funnel_ok: bool,
        copied: bool,
        get_state_fn,
    ):
        self.activity = activity
        self.public_url = public_url
        self.passcode = passcode
        self.is_admin = is_admin
        self.funnel_ok = funnel_ok
        self.copied = copied
        self.get_state = get_state_fn
        self.started_at = time.time()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        import sys
        if hasattr(sys.stdout, 'reconfigure'):
            try:
                sys.stdout.reconfigure(encoding='utf-8', errors='replace')
            except Exception:
                pass
        self.console = Console(force_terminal=True)

    def _fmt_uptime(self) -> str:
        sec = int(time.time() - self.started_at)
        h, rem = divmod(sec, 3600)
        m, s = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"

    def _status_badge(self, status: str) -> Text:
        mapping = {
            "running": ("● RUN", "bold yellow"),
            "working": ("● RUN", "bold yellow"),
            "queued": ("… QUEUE", "cyan"),
            "completed": ("OK DONE", "bold green"),
            "failed": ("× FAIL", "bold red"),
            "cancelled": ("- CANCEL", "dim"),
            "dependency_failed": ("× DEP_FAIL", "red"),
        }
        label, style = mapping.get(status, (status.upper(), "white"))
        return Text(label, style=style)

    def render(self) -> Layout:
        st = self.get_state()
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=5),
            Layout(name="middle", ratio=3),
            Layout(name="activity", ratio=2, minimum_size=8),
        )
        layout["middle"].split_row(
            Layout(name="sessions", ratio=2),
            Layout(name="jobs", ratio=3),
        )

        # --- Header ---
        h_text = Text()
        h_text.append(" WINDOWS PC MCP v3 ", style="bold black on cyan")
        h_text.append("  ")
        if self.funnel_ok:
            h_text.append("● FUNNEL ONLINE", style="bold green")
        else:
            h_text.append("● LOCAL ONLY", style="bold yellow")
        h_text.append(f"   UPTIME {self._fmt_uptime()}", style="dim")
        h_text.append(f"   CALLS: {self.activity.tool_calls}", style="bold white")
        h_text.append("\n ")
        h_text.append("URL: ", style="bold cyan")
        h_text.append(self.public_url, style="bold underline white")
        if self.copied:
            h_text.append("  (コピー済)", style="green")
        h_text.append("\n ")
        h_text.append("Passcode: ", style="bold magenta")
        h_text.append(self.passcode, style="bold white")
        h_text.append("   |   ")
        h_text.append("Admin: ", style="bold cyan")
        h_text.append("YES" if self.is_admin else "sudo+UAC", style="green" if self.is_admin else "yellow")
        h_text.append("   |   ")
        h_text.append("Ctrl+C で終了 (Funnel自動OFF)", style="dim")
        layout["header"].update(Panel(h_text, border_style="cyan", box=box.ROUNDED, padding=(0, 1)))

        # --- Left: Sessions & System ---
        s_tbl = Table(box=box.SIMPLE_HEAD, expand=True, show_edge=False, pad_edge=False)
        s_tbl.add_column("種別", style="cyan", width=9)
        s_tbl.add_column("ID / 名前", style="bold white")
        s_tbl.add_column("状態", style="green", justify="right", width=10)

        for sid, info in st.get("shells", []):
            s_tbl.add_row("PWSH", sid, info)
        for sid, info in st.get("ssh_sessions", []):
            s_tbl.add_row("SSH", sid, info)
        if not st.get("shells") and not st.get("ssh_sessions"):
            s_tbl.add_row("-", "[dim]常駐セッションなし[/dim]", "")

        disk_free = round(shutil.disk_usage(Path.home().anchor or "C:\\").free / (1024**3), 1)
        summary = Text()
        summary.append(f"OAuth Tokens: {st.get('oauth_tokens', 0)}  |  ", style="magenta")
        summary.append(f"Profiles: {st.get('profiles', 0)}  |  ", style="cyan")
        summary.append(f"C: 空き {disk_free} GB", style="green")

        left_box = Table.grid(expand=True)
        left_box.add_row(s_tbl)
        left_box.add_row(summary)
        layout["sessions"].update(
            Panel(left_box, title="[bold cyan]Sessions & Status[/bold cyan]", border_style="blue", box=box.ROUNDED)
        )

        # --- Right: GPU Queue & Async Jobs ---
        j_tbl = Table(box=box.SIMPLE_HEAD, expand=True, show_edge=False, pad_edge=False)
        j_tbl.add_column("ID", style="dim", width=13)
        j_tbl.add_column("Target", style="cyan", width=10)
        j_tbl.add_column("Status", width=10)
        j_tbl.add_column("Time", justify="right", width=7)
        j_tbl.add_column("Command", ratio=1, overflow="ellipsis", no_wrap=True)

        jobs = st.get("jobs", [])[-8:]
        if jobs:
            for jb in reversed(jobs):
                j_tbl.add_row(
                    jb["id"][:12],
                    jb["target"][:10],
                    self._status_badge(jb["status"]),
                    f"{jb['elapsed']:.1f}s",
                    jb["cmd"][:55],
                )
        else:
            j_tbl.add_row("-", "-", Text("IDLE", style="dim"), "-", "[dim]実行中・待機中のジョブなし[/dim]")

        layout["jobs"].update(
            Panel(j_tbl, title="[bold yellow]GPU Queue & Async Jobs[/bold yellow]", border_style="blue", box=box.ROUNDED)
        )

        # --- Bottom: Clean Activity Feed ---
        a_tbl = Table(box=None, expand=True, show_header=False, pad_edge=False)
        a_tbl.add_column("Time", style="dim", width=9)
        a_tbl.add_column("Tag", width=10)
        a_tbl.add_column("Event", ratio=1, overflow="ellipsis", no_wrap=True)

        tag_styles = {
            "TOOL": "bold cyan",
            "OAUTH": "bold magenta",
            "BLOCKED": "bold red",
            "WARN": "bold yellow",
            "SYS": "green",
        }
        events = self.activity.recent(10)
        if events:
            for ts, kind, body in events:
                a_tbl.add_row(ts, Text(f"[{kind}]", style=tag_styles.get(kind, "white")), body[:120])
        else:
            a_tbl.add_row("--:--:--", Text("[SYS]", style="green"), "Gemini Web からの接続を待機中...")

        layout["activity"].update(
            Panel(a_tbl, title="[bold green]Live Activity Feed (詳細: mcp_audit.log)[/bold green]", border_style="green", box=box.ROUNDED)
        )
        return layout

    def start(self) -> None:
        def _loop():
            with Live(self.render(), console=self.console, refresh_per_second=2, screen=True) as live:
                while not self._stop.is_set():
                    live.update(self.render())
                    self._stop.wait(0.5)

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
