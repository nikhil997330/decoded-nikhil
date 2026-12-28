"""Thread-safe HTTP/SOCKS5 Proxy Rotation Pool for Anti-429 Garena Logins."""
from __future__ import annotations

import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests


def normalize_proxy(raw: str) -> str:
    """Normalize common proxy formats into a requests-compatible URL.

    Accepted formats:
      - http://host:port
      - http://user:pass@host:port
      - https://... / socks5://... / socks5h://... / socks4://...
      - host:port
      - host:port:user:pass
      - user:pass@host:port
    """
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return ""
    # Strip surrounding quotes or trailing commas/semicolons
    s = s.strip(" ,;\"'")
    if not s:
        return ""

    if "://" in s:
        scheme, rest = s.split("://", 1)
        scheme = scheme.lower().strip()
        if scheme not in ("http", "https", "socks4", "socks4a", "socks5", "socks5h"):
            return ""
        # Convert socks5:// to socks5h:// so DNS resolves through proxy too
        if scheme == "socks5":
            scheme = "socks5h"
        if not rest or ":" not in rest:
            return ""
        return f"{scheme}://{rest}"

    if "@" in s:
        # user:pass@host:port
        return f"http://{s}"

    parts = s.split(":")
    if len(parts) == 2:
        host, port = parts[0].strip(), parts[1].strip()
        if host and port.isdigit():
            return f"http://{host}:{port}"
        return ""
    if len(parts) == 4:
        host, port, user, pwd = (p.strip() for p in parts)
        if host and port.isdigit() and user:
            return f"http://{user}:{pwd}@{host}:{port}"
        return ""
    return ""


def parse_proxy_text(raw: str) -> List[str]:
    """Parse newline- or comma-separated proxy list into deduplicated URLs."""
    seen = set()
    out: List[str] = []
    for line in re.split(r"[\r\n,]+", raw or ""):
        p = normalize_proxy(line)
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def mask_proxy(proxy_url: str) -> str:
    """Mask credentials before showing a proxy in logs."""
    try:
        sp = urlsplit(proxy_url)
        if sp.username or sp.password:
            hostport = sp.hostname or ""
            if sp.port:
                hostport += f":{sp.port}"
            return f"{sp.scheme}://***@{hostport}"
    except Exception:
        pass
    return proxy_url


class ProxyPool:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proxies: List[str] = []
        self._enabled: bool = False
        # scope: "oauth_only" (recommended, fastest) or "all_login"
        self._scope: str = "oauth_only"
        self._idx: int = 0
        self._cooldown_until: Dict[str, float] = {}
        self._cooldown_reason: Dict[str, str] = {}
        self._fails: Dict[str, int] = {}
        self._ok_count: Dict[str, int] = {}
        self._load_env()

    def _load_env(self) -> None:
        env_raw = (os.environ.get("JNL_PROXIES") or "").strip()
        if env_raw:
            parsed = parse_proxy_text(env_raw)
            if parsed:
                self._proxies = parsed
                self._enabled = True
        env_scope = (os.environ.get("JNL_PROXY_SCOPE") or "").strip().lower()
        if env_scope in ("oauth_only", "all_login"):
            self._scope = env_scope

    def configure(
        self,
        proxies: List[str],
        enabled: bool = True,
        scope: str = "oauth_only",
    ) -> None:
        cleaned = []
        seen = set()
        for p in proxies or []:
            np = normalize_proxy(p)
            if np and np not in seen:
                seen.add(np)
                cleaned.append(np)
        scope_val = scope if scope in ("oauth_only", "all_login") else "oauth_only"
        with self._lock:
            self._proxies = cleaned
            self._enabled = bool(enabled) and bool(cleaned)
            self._scope = scope_val
            self._idx = 0
            # Drop stale stats for removed proxies
            keep = set(cleaned)
            for d in (self._cooldown_until, self._cooldown_reason, self._fails, self._ok_count):
                for k in list(d.keys()):
                    if k not in keep:
                        d.pop(k, None)

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled) and bool(self._proxies)

    def clear(self) -> None:
        with self._lock:
            self._proxies = []
            self._enabled = False
            self._idx = 0
            self._cooldown_until.clear()
            self._cooldown_reason.clear()
            self._fails.clear()
            self._ok_count.clear()

    def should_use(self, stage: str = "oauth") -> bool:
        with self._lock:
            if not self._enabled or not self._proxies:
                return False
            if stage == "oauth":
                return True
            return self._scope == "all_login"

    def total_count(self) -> int:
        with self._lock:
            return len(self._proxies)

    def has_other_ready(self) -> bool:
        """True if proxies are enabled and at least 1 proxy is currently not on cooldown."""
        now = time.monotonic()
        with self._lock:
            if not self._enabled or len(self._proxies) < 2:
                return False
            return any(self._cooldown_until.get(p, 0.0) <= now for p in self._proxies)

    def next_proxy(self, exclude: Optional[set] = None) -> Optional[str]:
        """Round-robin pick a ready proxy; falls back to soonest-expiring if all cooling down."""
        now = time.monotonic()
        excl = exclude or set()
        with self._lock:
            if not self._enabled or not self._proxies:
                return None
            n = len(self._proxies)
            # First pass: find a ready proxy not in exclude
            for _ in range(n):
                p = self._proxies[self._idx % n]
                self._idx = (self._idx + 1) % n
                if p in excl:
                    continue
                if self._cooldown_until.get(p, 0.0) <= now:
                    return p
            # Second pass: all proxies cooling down — pick the one closest to ready
            candidates = [p for p in self._proxies if p not in excl]
            if not candidates:
                candidates = list(self._proxies)
            return min(candidates, key=lambda p: self._cooldown_until.get(p, 0.0))

    def mark_ok(self, proxy_url: str) -> None:
        if not proxy_url:
            return
        with self._lock:
            self._fails[proxy_url] = 0
            self._cooldown_until.pop(proxy_url, None)
            self._cooldown_reason.pop(proxy_url, None)
            self._ok_count[proxy_url] = self._ok_count.get(proxy_url, 0) + 1

    def mark_rate_limited(self, proxy_url: str, cooldown: float = 60.0) -> None:
        if not proxy_url:
            return
        with self._lock:
            self._cooldown_until[proxy_url] = time.monotonic() + max(5.0, float(cooldown))
            self._cooldown_reason[proxy_url] = "429"

    def mark_failed(self, proxy_url: str, cooldown: float = 90.0) -> None:
        if not proxy_url:
            return
        with self._lock:
            cnt = self._fails.get(proxy_url, 0) + 1
            self._fails[proxy_url] = cnt
            wait = min(300.0, max(15.0, float(cooldown)) * min(cnt, 3))
            self._cooldown_until[proxy_url] = time.monotonic() + wait
            self._cooldown_reason[proxy_url] = "dead"

    def snapshot(self) -> dict:
        now = time.monotonic()
        with self._lock:
            total = len(self._proxies)
            ready = 0
            cooling_429 = 0
            cooling_dead = 0
            for p in self._proxies:
                if self._cooldown_until.get(p, 0.0) <= now:
                    ready += 1
                elif self._cooldown_reason.get(p) == "429":
                    cooling_429 += 1
                else:
                    cooling_dead += 1
            return {
                "enabled": self._enabled,
                "scope": self._scope,
                "total": total,
                "ready": ready,
                "cooling_429": cooling_429,
                "cooling_dead": cooling_dead,
            }

    def raw_list(self) -> List[str]:
        with self._lock:
            return list(self._proxies)


def test_single_proxy(proxy_url: str, timeout: float = 8.0) -> Tuple[str, bool, int, str]:
    """Test if a proxy can reach Garena OAuth host over HTTPS."""
    t0 = time.monotonic()
    proxies = {"http": proxy_url, "https": proxy_url}
    try:
        r = requests.get(
            "https://100067.connect.garena.com/",
            proxies=proxies,
            timeout=timeout,
            verify=False,
            allow_redirects=False,
        )
        ms = int((time.monotonic() - t0) * 1000)
        # Any HTTP response < 500 proves proxy tunnel + TLS to Garena works
        if r.status_code < 500:
            return proxy_url, True, ms, f"HTTP {r.status_code}"
        return proxy_url, False, ms, f"HTTP {r.status_code}"
    except Exception as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return proxy_url, False, ms, type(exc).__name__


def test_proxies_batch(
    proxies: List[str],
    timeout: float = 8.0,
    max_workers: int = 16,
) -> Tuple[List[str], List[dict]]:
    """Concurrently test proxies and return (working_urls, detailed_results)."""
    cleaned = parse_proxy_text("\n".join(proxies or []))
    if not cleaned:
        return [], []
    working: List[str] = []
    details: List[dict] = []
    workers = min(max(1, len(cleaned)), max(1, max_workers))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="proxy-test") as pool:
        futs = [pool.submit(test_single_proxy, p, timeout) for p in cleaned]
        for fut in as_completed(futs):
            try:
                p, ok, ms, info = fut.result()
                details.append({
                    "proxy": mask_proxy(p),
                    "ok": ok,
                    "ms": ms,
                    "info": info,
                })
                if ok:
                    working.append(p)
            except Exception:
                pass
    details.sort(key=lambda x: (not x["ok"], x["ms"]))
    return working, details


PROXY_POOL = ProxyPool()
