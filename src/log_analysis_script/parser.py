import re
from datetime import datetime, timezone
from .event import Event

PREDEFINED = [
    ("combined", re.compile(
        r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<path>\S+)[^"]*" '
        r'(?P<status>\d{3}) (?P<size>\d+|-) '
        r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
    )),
    ("clf", re.compile(
        r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\d+|-)'
    )),
    ("syslog", re.compile(
        r'^(?P<ts>\w{3} +\d+ \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<proc>\S+)'
        r'(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$'
    )),
]

RE_IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
RE_IPV6 = re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F]{1,4}\b')
RE_TS = re.compile(r'\[(?P<ts>[^\]]+)\]|(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})')
RE_STATUS_QUOTED = re.compile(r'"\s*(?P<status>[1-5]\d{2})\b')
RE_STATUS_BARE = re.compile(r'(?<![.\d])(?P<status2>[1-5]\d{2})(?![.\d])')

def _status(line: str) -> int | None:
    m = RE_STATUS_QUOTED.search(line) or RE_STATUS_BARE.search(line)
    return int(m.group(1)) if m else None

RE_REQUEST = re.compile(r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*"')
RE_UA = re.compile(r'"(?P<ua>[^"]*)"\s*$')
RE_AUTH = re.compile(
    r'\b(sshd|sudo|pam)\b'
    r'|Failed (password|publickey)'
    r'|Accepted (password|publickey)'
    r'|authentication failure',
    re.IGNORECASE,
)

def _is_auth(line: str) -> bool:
    return bool(RE_AUTH.search(line))

TS_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%b %d %H:%M:%S",
]

def ts_converter(datetext: str) -> datetime | None:
    for form in TS_FORMATS:
        try:
            dt = datetime.strptime(datetext, form)
        except ValueError:
            continue
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    return None

def _group(m, name):
    try:
        return m.group(name)
    except IndexError:
        return None


def parse(log:str) -> Event | None:
    line = log.rstrip("\n")
    for name,format in PREDEFINED:
        normalize = format.match(line)
        if normalize:
            ts = ts_converter(normalize.group("ts"))
            
            ip = _group(normalize, "ip")
            
            if not ip: 
                ipsearch = RE_IPV4.search(line) or RE_IPV6.search(line) 
                ip = ipsearch.group(0) if ipsearch else ""

            if ts is None or not ip:
                return None
            if ts.year == 1900:
                ts = ts.replace(year=datetime.now(tz=timezone.utc).year)

            status = _group(normalize, "status")
            kind = "auth" if _is_auth(line) else "web"

            if name == "syslog":
                msg = normalize.group("msg")
                req = RE_REQUEST.search(msg)
                ua = RE_UA.search(msg)
                web = {
                    "method": req.group("method") if req else None,
                    "path": req.group("path") if req else None,
                    "status_code": None if kind == "auth" else _status(msg),
                    "user_agent": ua.group("ua") if ua else None,
                }
            else:
                web = {
                    "path": _group(normalize, "path"),
                    "method": _group(normalize, "method"),
                    "status_code": int(status) if status else None,
                    "user_agent": _group(normalize, "ua"),
                }

            return Event(
                timestamp=ts,
                source_ip=ip,
                host=_group(normalize, "host") or "",
                event_type=kind,
                source=kind,
                raw=line,
                username=_group(normalize, "user"),
                **web,
            )
    return heuristic(log)

def heuristic(log: str) -> Event | None:
    ip = RE_IPV4.search(log) or RE_IPV6.search(log)
    ts = RE_TS.search(log) 
    if ts:
        ts = ts_converter(ts.group("ts") or ts.group("iso"))
    if ip and ts:
        req = RE_REQUEST.search(log)
        ua = RE_UA.search(log)
        kind = "auth" if _is_auth(log) else "web"
        return Event(
            timestamp=ts,
            source_ip=ip.group(0),
            event_type=kind,
            source=kind,
            host="",
            raw=log,
            path=req.group("path") if req else None,
            method=req.group("method") if req else None,
            status_code=None if kind == "auth" else _status(log),
            user_agent=ua.group("ua") if ua else None,
        )
    return None

