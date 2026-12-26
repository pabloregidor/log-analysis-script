from collections import deque
from datetime import datetime

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from .burst import Burst
from .event import Event
from .window import Window

console = Console()


def show_event(ev: Event) -> None:
    table = Table(title="Event", show_header=True, header_style="bold cyan")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("timestamp", ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"))
    table.add_row("source_ip", ev.source_ip)
    table.add_row("host", ev.host)
    table.add_row("event_type", ev.event_type)
    table.add_row("source", ev.source)
    if ev.username:
        table.add_row("username", ev.username)
    if ev.method:
        table.add_row("method", ev.method)
    if ev.path:
        table.add_row("path", ev.path)
    if ev.status_code is not None:
        color = "red" if ev.status_code >= 400 else "green"
        table.add_row("status_code", f"[{color}]{ev.status_code}[/{color}]")
    if ev.user_agent:
        table.add_row("user_agent", ev.user_agent)
    console.print(table)
    console.print(f"[dim]raw: {ev.raw}[/dim]")


class Dashboard:
    """Live panel: recent events, active entities and counters."""

    def __init__(
        self,
        window: Window,
        active_bursts: dict[str, Burst],
        closed_bursts: list[Burst],
        max_events: int = 15,
    ):
        self.window = window
        self.active_bursts = active_bursts
        self.closed_bursts = closed_bursts
        self.max_events = max_events
        self.recent: deque[Event] = deque(maxlen=max_events)
        self.parsed = 0
        self.malformed = 0
        self.burst_count = 0
        self.last_burst = "-"
        self.malformed_lines: deque[str] = deque(maxlen=10)

    def add_event(self, ev: Event, burst: bool) -> None:
        self.parsed += 1
        self.recent.append(ev)
        if burst:
            self.burst_count += 1
            self.last_burst = f"{ev.source_ip} at {ev.timestamp:%H:%M:%S}"

    def add_malformed(self, raw: str) -> None:
        self.malformed += 1
        self.malformed_lines.append(raw.rstrip())
        self.recent.append(Event(
            timestamp=datetime.now(), source_ip="-", host="-",
            event_type="malformed", source="web", raw=raw.rstrip(),
        ))

    def _events_table(self) -> Table:
        table = Table(title=f"Recent events ({len(self.recent)})", expand=True)
        for col in ("time", "ip", "status", "method", "path", "user_agent"):
            table.add_column(col)
        for ev in reversed(self.recent):
            status = str(ev.status_code) if ev.status_code is not None else "-"
            if ev.status_code is not None and ev.status_code >= 400:
                status = f"[red]{status}[/red]"
            table.add_row(
                ev.timestamp.strftime("%H:%M:%S"),
                ev.source_ip or "-",
                status,
                ev.method or "-",
                ev.path or "-",
                (ev.user_agent or "-")[:24],
            )
        return table

    def _entities_table(self) -> Table:
        table = Table(title="Active entities", expand=True)
        for col in ("ip", "events", "last_seen"):
            table.add_column(col)
        for ip, queue in sorted(
            self.window.event_queue.items(),
            key=lambda kv: len(kv[1]), reverse=True,
        ):
            if not queue:
                continue
            table.add_row(ip, str(len(queue)), queue[-1][0].strftime("%H:%M:%S"))
        return table

    def _malformed_table(self) -> Table:
        table = Table(title=f"Malformed ({self.malformed})", expand=True)
        table.add_column("line")
        for line in reversed(self.malformed_lines):
            table.add_row(line[:60])
        return table

    def _bursts_table(self, max_rows: int = 10) -> Table:
        total = len(self.active_bursts) + len(self.closed_bursts)
        table = Table(title=f"Bursts ({len(self.active_bursts)} active / {total} total)", expand=True)
        for col in ("state", "level", "ip", "count", "window", "codes", "vt", "paths"):
            table.add_column(col)

        active_rows = [
            ("active", b)
            for b in sorted(self.active_bursts.values(), key=lambda b: b.end, reverse=True)
        ]
        closed_rows = [("closed", b) for b in reversed(self.closed_bursts)]
        for state, b in (active_rows + closed_rows)[:max_rows]:
            state_txt = "[yellow]active[/yellow]" if state == "active" else "[dim]closed[/dim]"
            level_txt = f"[yellow]{b.level}[/yellow]" if b.level == "warning" else f"[red]{b.level}[/red]"
            if "mal" in b.vt_verdict:
                vt_txt = f"[red]{b.vt_verdict}[/red]"
            elif "susp" in b.vt_verdict:
                vt_txt = f"[yellow]{b.vt_verdict}[/yellow]"
            elif "clean" in b.vt_verdict:
                vt_txt = f"[green]{b.vt_verdict}[/green]"
            else:
                vt_txt = f"[dim]{b.vt_verdict}[/dim]"
            codes = ",".join(str(c) for c in sorted(b.status_codes)) or "-"
            paths = ", ".join(sorted(b.paths)) or "-"
            window_txt = f"{b.start:%H:%M:%S}-{b.end:%H:%M:%S}"
            table.add_row(
                state_txt,
                level_txt,
                b.ip,
                str(b.count),
                window_txt,
                codes,
                vt_txt,
                paths[:40],
            )
        return table

    def _stats_panel(self) -> Panel:
        body = (
            f"parsed: [green]{self.parsed}[/green]  "
            f"malformed: [red]{self.malformed}[/red]  "
            f"bursts: [yellow]{self.burst_count}[/yellow]\n"
            f"last burst: {self.last_burst}"
        )
        return Panel(body, title="Counters")

    def render(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="events", ratio=2),
            Layout(name="bursts", ratio=2),
            Layout(name="bottom", ratio=2),
        )
        layout["bottom"].split_row(
            Layout(name="entities"),
            Layout(name="malformed"),
            Layout(name="stats", size=40),
        )
        layout["events"].update(Panel(self._events_table()))
        layout["bursts"].update(Panel(self._bursts_table()))
        layout["entities"].update(Panel(self._entities_table()))
        layout["malformed"].update(Panel(self._malformed_table()))
        layout["stats"].update(self._stats_panel())
        return layout

    def update(self, live: Live) -> None:
        live.update(self.render())