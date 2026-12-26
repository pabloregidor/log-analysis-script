from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Self

from .event import Event


@dataclass
class Burst:
    ip: str
    start: datetime
    end: datetime
    count: int = 0
    paths: set[str] = field(default_factory=set)
    user_agents: set[str] = field(default_factory=set)
    status_codes: set[int] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    level: str = "warning"
    vt_verdict: str = "-"
    sample_raw: str = ""

    def add_event(self, ev: Event) -> None:
        if ev.timestamp < self.start:
            self.start = ev.timestamp
        if ev.timestamp > self.end:
            self.end = ev.timestamp
        self.count += 1
        if ev.path:
            self.paths.add(ev.path)
        if ev.user_agent:
            self.user_agents.add(ev.user_agent)
        if ev.status_code is not None:
            self.status_codes.add(ev.status_code)
        if ev.source:
            self.sources.add(ev.source)
        if ev.host:
            self.hosts.add(ev.host)
        if not self.sample_raw:
            self.sample_raw = ev.raw

    @classmethod
    def from_events(cls, ip: str, events: Iterable[Event]) -> Self:
        event_list = list(events)
        if not event_list:
            raise ValueError("events cannot be empty")
        first_ts = event_list[0].timestamp
        burst = cls(ip=ip, start=first_ts, end=first_ts)
        for ev in event_list:
            burst.add_event(ev)
        return burst

