from pathlib import Path
from parser import parse
from display import Dashboard, console
from window import Window
from burst import Burst
from rich.live import Live
import sys
import argparse 
import time
import os

class App:
    focus_path:str
    window: Window
    threshold: int
    vt_key: str
    is_dir: bool
    dashboard: Dashboard
    bursts: dict[str, Burst]


    def __init__(self, path, window, threshold, vt_key):
        self.focus_path = Path(path)
        self.window = Window(window, threshold)
        self.dashboard = Dashboard(self.window)
        self.vt_key = vt_key
        if not self.focus_path.exists():
            sys.exit("ruta no encontrada")
        self.is_dir = self.focus_path.is_dir()
        self.bursts = {}


    def run(self):
        if self.is_dir:
            print("Es un directorio")
        else:
            with open(self.focus_path, encoding="utf-8", errors="replace") as f:
                f.seek(0,os.SEEK_END)

                try:
                    with Live(self.dashboard.render(), console=console, refresh_per_second=2) as live:
                        while True:
                            self._tail_file(f)
                            live.update(self.dashboard.render())
                except KeyboardInterrupt:
                    print("Bye")



    def _tail_file(self, stream):
        newline = stream.readline()
        if newline:
            l = parse(newline)
            if l:
                burst = self.window.insert(l)
                self.dashboard.add_event(l, burst)
            else:
                self.dashboard.add_malformed(newline)
        else:
            time.sleep(2)
        
        


def main():
    parser = argparse.ArgumentParser(description="This script start a service that analyze a log when it is passed as an argument, or an entire directory when the argument is one in search of IoCs.")
    parser.add_argument("path")                                 #File or directory
    parser.add_argument("--window", type=int, default=60)       #Time of the sliding window
    parser.add_argument("--threshold", type=int, default=10)    #The number of errors to warning
    parser.add_argument("--vt-key")                             #VirusTotal api key

    args = parser.parse_args()

    app = App(args.path, args.window, args.threshold, args.vt_key)
    app.run()

if __name__ == "__main__":
    main()
