import asyncio
import ipaddress
import json
import time
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


@dataclass(frozen=True)
class VTResult:
    summary: str
    malicious: int = 0
    suspicious: int = 0
    cacheable: bool = True


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class VTClient:
    def __init__(self, api_key: str, min_interval: float = 15.0, timeout: float = 10.0):
        self.api_key = api_key
        self.min_interval = min_interval
        self.timeout = timeout
        self._cache: dict[str, VTResult] = {}
        self._lock = asyncio.Lock()
        self._last_call = 0.0

    def _fetch_sync(self, ip: str) -> VTResult:
        url = VT_IP_URL.format(ip=quote(ip, safe=""))
        req = Request(url, headers={"x-apikey": self.api_key})
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 404:
                return VTResult(summary="not found", cacheable=True)
            if exc.code == 429:
                return VTResult(summary="rate limited", cacheable=False)
            return VTResult(summary=f"http {exc.code}", cacheable=False)
        except (URLError, TimeoutError, OSError, json.JSONDecodeError):
            return VTResult(summary="error", cacheable=False)

        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))

        if malicious > 0:
            return VTResult(
                summary=f"{malicious}/{total} mal",
                malicious=malicious,
                suspicious=suspicious,
            )
        if suspicious > 0:
            return VTResult(summary=f"{suspicious}/{total} susp", suspicious=suspicious)
        return VTResult(summary=f"0/{total} clean" if total else "clean")

    async def lookup(self, ip: str) -> VTResult:
        if not is_public_ip(ip):
            return VTResult(summary="private", cacheable=False)

        cached = self._cache.get(ip)
        if cached is not None:
            return cached

        async with self._lock:
            cached = self._cache.get(ip)
            if cached is not None:
                return cached

            wait = self.min_interval - (time.monotonic() - self._last_call)
            if wait > 0:
                await asyncio.sleep(wait)

            result = await asyncio.to_thread(self._fetch_sync, ip)
            self._last_call = time.monotonic()
            if result.cacheable:
                self._cache[ip] = result
            return result
