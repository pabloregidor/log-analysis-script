# log-analysis-script

Real-time log monitor built with Python, `asyncio`, and `rich`. It watches a single log file or the top level of a directory (`.log` and `.txt` files), parses incoming lines, and groups IPs that cross a threshold within a sliding window into bursts. Pass a VirusTotal API key and it checks public IPs in the background without freezing the terminal UI.

The only external dependency is `rich`. VirusTotal requests use `urllib.request` inside `asyncio.to_thread`.

## Requirements and setup

Python 3.12+ and `uv`.

```bash
uv sync
```

This installs `rich` and exposes the `log-analysis-script` command in editable mode.

## Usage

Watch a single file:

```bash
uv run log-analysis-script samples/hola.txt
```

Adjust the window and threshold (defaults are 60 seconds and 10 events):

```bash
uv run log-analysis-script samples/hola.txt --window 10 --threshold 5
```

Watch top-level `.log` and `.txt` files in a directory, enrich public IPs with VirusTotal, and save detected bursts to JSON on exit:

```bash
uv run log-analysis-script /var/log/nginx --vt-key YOUR_API_KEY --output bursts.json
```

You can also run it as a module with `uv run python -m log_analysis_script <path>`.

### Options

| Argument | Default | Description |
| --- | --- | --- |
| `path` | required | Log file or directory to watch |
| `--window` | `60` | Sliding window length in seconds per IP |
| `--threshold` | `10` | Minimum events inside the window to open a burst |
| `--vt-key` | `None` | VirusTotal API v3 key |
| `--output` | `None` | Path to write detected bursts as JSON on `Ctrl+C` |

## How it works

When pointed at an existing file, the reader seeks to the end (`SEEK_END`) and only processes new lines. Directory mode does the same for files that already exist at startup; if a new `.log` or `.txt` file shows up later, it reads that file from line one so early events are not missed. Truncated files reset to offset 0, and rotated files (inode change) reopen from the beginning.

Each reader is a `_tail_file` task pushing lines into a shared `asyncio.Queue`. A single consumer (`_process_queue`) pops lines in order, runs them through `parser.py` (`combined`, `clf`, `syslog`, and a heuristic fallback), and updates the IP's sliding window. When an IP crosses the threshold for the first time, `Burst.from_events` builds a burst from every event already in that window, so you keep the earlier paths and timestamps instead of firing an alert per line.

Bursts start at level `warning`. Once an IP stays quiet past `--window`, `_ui_loop` moves its burst to the closed list. When `--vt-key` is set, a lookup fires once per new burst with a 15-second gap between API calls (matching VirusTotal's free tier limit of 4 requests per minute) and caches valid results in memory. Malicious hits bump the burst level to `critical`; suspicious-only hits bump it to `high`.

Pressing `Ctrl+C` cancels active tasks, prints a summary in the terminal, and writes the JSON file if `--output` was provided.

## Try it locally

Start the monitor in one terminal:

```bash
uv run log-analysis-script samples/hola.txt --window 10 --threshold 5
```

Append five lines with the current timestamp from another terminal:

```bash
for i in 1 2 3 4 5; do
  printf '%s web01 nginx[100]: 198.51.100.77 "GET /p%s HTTP/1.1" 404 10 "-" "nikto/2.5"\n' "$(LC_ALL=C date '+%b %d %H:%M:%S')" "$i" >> samples/hola.txt
done
```

The sample IPs (`198.51.100.x`, `203.0.113.x`, `10.x`, `172.16.x`) are private or reserved for documentation, so they show up as `private` even with `--vt-key` and do not burn API quota.

## Layout

```text
src/log_analysis_script/
├── __init__.py
├── __main__.py   # CLI, App class, and asyncio loop
├── event.py      # Event dataclass
├── parser.py     # combined, clf, syslog, and heuristic parsers
├── window.py     # Sliding window per IP
├── burst.py      # Burst dataclass and event aggregation
├── vt.py         # VirusTotal client with cache and rate limit
└── display.py    # Live terminal dashboard with rich
samples/
└── hola.txt      # Sample log lines
```

## Notes and limits

File tailing checks for new lines every `0.2` seconds. Regular disk files do not block like sockets on Linux, so avoiding polling would require `inotify` and an extra dependency. For local log monitoring, CPU usage is negligible.

Directory mode only watches the top level (`iterdir()`) and skips anything without a `.log` or `.txt` extension. Burst expiration compares `burst.end` against `datetime.now()`, so replaying lines with old timestamps closes those bursts right away.
