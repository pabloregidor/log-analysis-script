# log-analysis-script

Real-time log monitor built with Python, `asyncio`, and `rich`. It watches a single log file or the top level of a directory (`.log` and `.txt` files), parses incoming lines, and groups IPs that repeatedly trigger errors within a sliding window into bursts. If you provide a VirusTotal API key, it checks public IPs in the background without freezing the terminal UI.

The only runtime dependency is `rich`. VirusTotal requests use `urllib.request` inside `asyncio.to_thread`.

## Requirements and setup

Python 3.12+ and `uv`.

```bash
uv sync
```

This installs `rich` and exposes the `log-analysis-script` command in editable mode.

## Usage

Replay the included demo log from line one in a single command:

```bash
uv run log-analysis-script samples/demo.log --window 10 --threshold 5 --from-start
```

Watch a live file (new lines only):

```bash
uv run log-analysis-script /var/log/nginx/access.log
```

Watch top-level `.log` and `.txt` files in a directory, enrich public IPs with VirusTotal, and save detected bursts to JSON on exit:

```bash
export VT_API_KEY=your_api_key
uv run log-analysis-script /var/log/nginx --output bursts.json
```

Passing the key via `VT_API_KEY` keeps it out of shell history and `ps aux`; `--vt-key` is still accepted if you want to override it. You can also run the package as a module with `uv run python -m log_analysis_script <path>`.

### Options

| Argument | Default | Description |
| --- | --- | --- |
| `path` | required | Log file or directory to watch |
| `--window` | `60` | Sliding window length in seconds per IP |
| `--threshold` | `10` | Minimum events inside the window to open a burst |
| `--vt-key` | `$VT_API_KEY` | VirusTotal API v3 key |
| `--output` | `None` | Path to write detected bursts as JSON on `Ctrl+C` |
| `--from-start` | `False` | Read existing lines at startup instead of seeking to the end |
| `--all-events` | `False` | Count every parsed event toward bursts, not just errors |

## How it works

By default, the reader seeks to the end (`SEEK_END`) of existing files and only processes new lines. Pass `--from-start` to analyze existing content right away. In directory mode, files created after startup are always read from line one so early events are not missed. Truncated files reset to offset 0, and rotated files (inode change) reopen from the beginning.

Each reader is a `_tail_file` task pushing lines into a shared `asyncio.Queue`. A single consumer (`_process_queue`) pops lines in order, runs them through `parser.py` (`combined`, `clf`, `syslog`, and a heuristic fallback), and normalizes every timestamp to UTC so mixed log formats can be compared safely. Syslog lines without an IP are dropped.

By default only error events count toward bursts: HTTP status `>= 400` for web logs, and authentication failures (`Failed password`, `Failed publickey`, `authentication failure`) for auth logs. Pass `--all-events` to track normal traffic too. When an IP crosses the threshold for the first time, `Burst.from_events` builds a burst from every event already in that window, so you keep the earlier paths and timestamps instead of firing an alert per line.

Bursts start at level `warning`. Once an IP stays quiet past `--window`, `_ui_loop` moves its burst to the closed list. When a VirusTotal key is configured, a lookup fires once per new burst with a 15-second gap between API calls (matching VirusTotal's free tier limit of 4 requests per minute) and caches valid results in memory. Malicious hits bump the burst level to `critical`; suspicious-only hits bump it to `high`.

Pressing `Ctrl+C` cancels active tasks, prints a summary in the terminal, and writes the JSON file if `--output` was provided.

## Tests

```bash
uv run --with pytest pytest
```

GitHub Actions runs the same suite on every push and pull request (see `.github/workflows/ci.yml`).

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
└── demo.log      # Sample log lines
tests/
├── test_parser.py
└── test_window_burst.py
```

## Notes and limits

File tailing checks for new lines every `0.2` seconds. Regular disk files do not block like sockets on Linux, so avoiding polling would require `inotify` and an extra dependency. For local log monitoring, CPU usage is negligible.

Directory mode only watches the top level (`iterdir()`) and skips anything without a `.log` or `.txt` extension. Burst expiration compares `burst.end` against `datetime.now()`, so replaying lines with old timestamps closes those bursts right away. The sample IPs (`198.51.100.x`, `203.0.113.x`, `10.x`, `172.16.x`) are private or reserved for documentation, so they show up as `private` even with a VirusTotal key.
