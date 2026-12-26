import argparse
import asyncio
import os
import sys
from datetime import datetime
from pathlib import Path

from rich.live import Live

from .burst import Burst
from .display import Dashboard, console
from .event import Event
from .parser import parse
from .window import Window


class App:
    focus_path: Path
    window: Window
    vt_key: str | None
    is_dir: bool
    dashboard: Dashboard
    bursts: dict[str, Burst]
    closed_bursts: list[Burst]
    queue: asyncio.Queue[str]
    last_event_ts: datetime | None

    def __init__(self, path: str, window: int, threshold: int, vt_key: str | None):
        self.focus_path = Path(path)
        self.window = Window(window, threshold)
        self.vt_key = vt_key
        if not self.focus_path.exists():
            sys.exit("ruta no encontrada")
        self.is_dir = self.focus_path.is_dir()
        self.bursts = {}
        self.closed_bursts = []
        self.dashboard = Dashboard(self.window, self.bursts, self.closed_bursts)
        self.queue = asyncio.Queue()
        self.last_event_ts = None


    async def run(self) -> None:
        if self.is_dir:
            print("Es un directorio")
            return

        with Live(self.dashboard.render(), console=console, refresh_per_second=2) as live:
            await asyncio.gather(
                self._tail_file(self.focus_path),
                self._process_queue(),
                self._ui_loop(live),
            )



    async def _tail_file(self, path: Path) -> None:
        with open(path, encoding="utf-8", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            while True:
                newline = f.readline()
                if newline:
                    await self.queue.put(newline)
                else:
                    await asyncio.sleep(0.2)

    def _handle_event(self, ev: Event) -> None:
        if self.last_event_ts is None or ev.timestamp > self.last_event_ts:
            self.last_event_ts = ev.timestamp

        is_new_burst = False
        if self.window.insert(ev):
            ip = ev.source_ip
            if ip not in self.bursts:
                events = (e for _, e in self.window.event_queue[ip])
                self.bursts[ip] = Burst.from_events(ip, events)
                is_new_burst = True
            else:
                self.bursts[ip].add_event(ev)

        self.dashboard.add_event(ev, is_new_burst)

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
        
        


def main():
    parser = argparse.ArgumentParser(description="This script start a service that analyze a log when it is passed as an argument, or an entire directory when the argument is one in search of IoCs.")
    parser.add_argument("path")                                 #File or directory
    parser.add_argument("--window", type=int, default=60)       #Time of the sliding window
    parser.add_argument("--threshold", type=int, default=10)    #The number of errors to warning
    parser.add_argument("--vt-key")                             #VirusTotal api key

    args = parser.parse_args()

    app = App(args.path, args.window, args.threshold, args.vt_key)
    try:
        asyncio.run(app.run())
    except KeyboardInterrupt:
        print("Bye")

if __name__ == "__main__":
    main()
