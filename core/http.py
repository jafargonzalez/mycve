"""Shared HTTP helper with retry/backoff and on-disk caching of raw fetches."""
from __future__ import annotations

import json
import pathlib
import time

import requests

UA = "cve-assistant/1.0 (security research; contact: local)"


class Http:
    def __init__(self, cache_dir: pathlib.Path | None = None, min_interval: float = 0.0):
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA
        self.cache_dir = cache_dir
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)
        self.min_interval = min_interval
        self._last = 0.0

    def get(self, url: str, *, params: dict | None = None, headers: dict | None = None,
            timeout: int = 60, retries: int = 4, cache_key: str | None = None):
        """Returns parsed JSON (or text when not JSON). Caches raw body if cache_dir."""
        if self.cache_dir and cache_key:
            f = self.cache_dir / cache_key
            if f.exists():
                try:
                    return json.loads(f.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    pass
        wait = self.min_interval - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        last_err: Exception | None = None
        for attempt in range(retries):
            try:
                self._last = time.time()
                r = self.s.get(url, params=params, headers=headers, timeout=timeout)
                if r.status_code in (429, 502, 503, 504):
                    ra = int(r.headers.get("Retry-After", 0) or 0)
                    time.sleep(max(ra, 6 * (attempt + 1)))
                    continue
                r.raise_for_status()
                if self.cache_dir and cache_key:
                    (self.cache_dir / cache_key).write_text(r.text, encoding="utf-8")
                try:
                    return r.json()
                except ValueError:
                    return r.text
            except requests.RequestException as e:
                last_err = e
                time.sleep(3 * (attempt + 1))
        raise RuntimeError(f"GET {url} failed: {last_err}")

    def get_raw(self, url: str, *, params: dict | None = None,
                headers: dict | None = None, timeout: int = 60, retries: int = 3,
                cache_key: str | None = None) -> str | None:
        """Return response text (HTML), cached on disk. None on permanent failure."""
        if self.cache_dir and cache_key:
            f = self.cache_dir / cache_key
            if f.exists():
                return f.read_text(encoding="utf-8", errors="replace")
        wait = self.min_interval - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        for attempt in range(retries):
            try:
                self._last = time.time()
                r = self.s.get(url, params=params, headers=headers, timeout=timeout)
                if r.status_code == 404:
                    return None
                if r.status_code in (403, 401):
                    return None
                if r.status_code in (429, 502, 503, 504):
                    ra = int(r.headers.get("Retry-After", 0) or 0)
                    time.sleep(max(ra, 5 * (attempt + 1)))
                    continue
                r.raise_for_status()
                if self.cache_dir and cache_key:
                    (self.cache_dir / cache_key).write_text(
                        r.text, encoding="utf-8", errors="replace")
                return r.text
            except requests.RequestException:
                time.sleep(3 * (attempt + 1))
        return None
