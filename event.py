from dataclasses import dataclass 
from datetime import datetime
from typing import Literal

@dataclass
class Event:
    timestamp: datetime
    source_ip: str
    host: str
    event_type: str
    source: Literal["auth", "web"]
    raw: str

    username: str       | None = None
    path: str           | None = None
    method: str         | None = None
    status_code: int    | None = None
    user_agent: str     | None = None

