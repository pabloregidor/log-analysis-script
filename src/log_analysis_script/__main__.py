import argparse
import asyncio
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from rich.live import Live

from .burst import Burst
from .display import Dashboard, console
from .event import Event
from .parser import parse
from .vt import VTClient
from .window import Window


LOG_EXTENSIONS = {".log", ".txt"}
RE_AUTH_FAILURE = re.compile(
    r"Failed (password|publickey)|authentication failure",
    re.IGNORECASE,
)


def _is_error_event(ev: Event) -> bool:
    if ev.source == "auth":
        return bool(RE_AUTH_FAILURE.search(ev.raw))
    return ev.status_code is not None and ev.status_code >= 400


class App:
    focus_path: Path
    window: Window
    vt_key: str | None
    from_start: bool
    all_events: bool
    is_dir: bool
    dashboard: Dashboard
    bursts: dict[str, Burst]
    closed_bursts: list[Burst]
    queue: asyncio.Queue[str]
    vt_client: VTClient | None
    _tail_tasks: dict[Path, asyncio.Task[None]]
    _vt_tasks: set[asyncio.Task[None]]

    def __init__(
        self,
        path: str,
        window: int,
        threshold: int,
        vt_key: str | None,
        from_start: bool = False,
        all_events: bool = False,
    ):
        self.focus_path = Path(path)
        self.window = Window(window, threshold)
        self.vt_key = vt_key
        self.from_start = from_start
        self.all_events = all_events
        self.vt_client = VTClient(vt_key) if vt_key else None
        if not self.focus_path.exists():
            sys.exit("Path not found")
        self.is_dir = self.focus_path.is_dir()
        self.bursts = {}
        self.closed_bursts = []
        self.dashboard = Dashboard(self.window, self.bursts, self.closed_bursts)
        self.queue = asyncio.Queue()
        self._tail_tasks = {}
        self._vt_tasks = set()

    async def run(self) -> None:
        source_task = (
            self._watch_dir(self.focus_path)
            if self.is_dir
            else self._tail_file(self.focus_path, from_start=self.from_start)
        )
        try:
            with Live(self.dashboard.render(), console=console, refresh_per_second=2) as live:
                await asyncio.gather(
                    source_task,
                    self._process_queue(),
                    self._ui_loop(live),
                )
        finally:
            vt_tasks = list(self._vt_tasks)
            for task in vt_tasks:
                task.cancel()
            await asyncio.gather(*vt_tasks, return_exceptions=True)

    async def _tail_file(self, path: Path, from_start: bool = False) -> None:
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            return

        try:
            if not from_start:
                f.seek(0, os.SEEK_END)
            inode = os.fstat(f.fileno()).st_ino

            while True:
                newline = f.readline()
                if newline:
                    await self.queue.put(newline)
                    continue

                await asyncio.sleep(0.2)
                try:
                    stat = path.stat()
                except OSError:
                    continue

                if stat.st_ino != inode:
                    f.close()
                    try:
                        f = open(path, encoding="utf-8", errors="replace")
                    except OSError:
                        return
                    inode = os.fstat(f.fileno()).st_ino
                elif stat.st_size < f.tell():
                    f.seek(0)
        finally:
            if not f.closed:
                f.close()

    async def _watch_dir(self, directory: Path) -> None:
        first_scan = True
        try:
            while True:
                current = {
                    p
                    for p in directory.iterdir()
                    if p.is_file() and p.suffix.lower() in LOG_EXTENSIONS
                }

                for path in current - self._tail_tasks.keys():
                    self._tail_tasks[path] = asyncio.create_task(
                        self._tail_file(path, from_start=self.from_start or not first_scan)
                    )

                for path in self._tail_tasks.keys() - current:
                    task = self._tail_tasks.pop(path)
                    task.cancel()

                first_scan = False
                await asyncio.sleep(1.0)
        finally:
            tasks = list(self._tail_tasks.values())
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._tail_tasks.clear()

    def _handle_event(self, ev: Event) -> None:
        is_new_burst = False
        if (self.all_events or _is_error_event(ev)) and self.window.insert(ev):
            ip = ev.source_ip
            if ip not in self.bursts:
                events = (e for _, e in self.window.event_queue[ip])
                burst = Burst.from_events(ip, events)
                self.bursts[ip] = burst
                is_new_burst = True
                if self.vt_client is not None:
                    burst.vt_verdict = "checking..."
                    task = asyncio.create_task(self._enrich_burst(burst))
                    self._vt_tasks.add(task)
                    task.add_done_callback(self._vt_tasks.discard)
            else:
                self.bursts[ip].add_event(ev)

        self.dashboard.add_event(ev, is_new_burst)

    async def _enrich_burst(self, burst: Burst) -> None:
        if self.vt_client is None:
            return
        result = await self.vt_client.lookup(burst.ip)
        burst.vt_verdict = result.summary
        if result.malicious > 0:
            burst.level = "critical"
        elif result.suspicious > 0 and burst.level == "warning":
            burst.level = "high"

    def _expire_bursts(self) -> None:
        expired = [
            ip
            for ip, burst in self.bursts.items()
            if datetime.now(tz=burst.end.tzinfo) - burst.end > self.window.win_time
        ]
        for ip in expired:
            self.closed_bursts.append(self.bursts.pop(ip))

    async def _process_queue(self) -> None:
        while True:
            line = await self.queue.get()
            ev = parse(line)
            if ev:
                self._handle_event(ev)
            else:
                self.dashboard.add_malformed(line)

    async def _ui_loop(self, live: Live) -> None:
        while True:
            self._expire_bursts()
            live.update(self.dashboard.render())
            await asyncio.sleep(0.5)

    def _all_bursts(self) -> list[Burst]:
        return [*self.closed_bursts, *self.bursts.values()]

    def print_summary(self) -> None:
        bursts = self._all_bursts()
        console.print(
            f"\n[bold]Summary:[/bold] parsed={self.dashboard.parsed} "
            f"malformed={self.dashboard.malformed} bursts={len(bursts)}"
        )
        for b in bursts:
            paths = ", ".join(sorted(b.paths)) or "-"
            console.print(
                f"  - ({b.level}) {b.ip} count={b.count} "
                f"{b.start:%H:%M:%S}-{b.end:%H:%M:%S} vt={b.vt_verdict} paths={paths}"
            )

    def export_bursts(self, output_path: Path) -> None:
        data = [
            {
                "ip": b.ip,
                "level": b.level,
                "start": b.start.isoformat(),
                "end": b.end.isoformat(),
                "count": b.count,
                "vt_verdict": b.vt_verdict,
                "status_codes": sorted(b.status_codes),
                "paths": sorted(b.paths),
                "user_agents": sorted(b.user_agents),
                "sources": sorted(b.sources),
                "hosts": sorted(b.hosts),
                "sample_raw": b.sample_raw,
            }
            for b in self._all_bursts()
        ]
        output_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"Saved {len(data)} burst(s) to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze a log file or directory in real time for IP bursts and IoCs."
    )
    parser.add_argument("path")                                 # File or directory
    parser.add_argument("--window", type=int, default=60)       # Sliding window in seconds
    parser.add_argument("--threshold", type=int, default=10)    # Events needed to open a burst
    parser.add_argument("--vt-key", default=os.getenv("VT_API_KEY"))  # VirusTotal API key
    parser.add_argument("--output")                             # Optional JSON output for detected bursts
    parser.add_argument("--from-start", action="store_true")    # Read existing lines on startup
    parser.add_argument("--all-events", action="store_true")    # Count non-error events toward bursts

    args = parser.parse_args()

    app = App(
        args.path,
        args.window,
        args.threshold,
        args.vt_key,
        from_start=args.from_start,
        all_events=args.all_events,
    )
    try:
        asyncio.run(app.run())
    except KeyboardInterrupt:
        app.print_summary()
        if args.output:
            app.export_bursts(Path(args.output))
        print("Bye")

if __name__ == "__main__":
    main()
