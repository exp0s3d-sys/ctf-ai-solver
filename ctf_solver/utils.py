from __future__ import annotations

import re

import requests

from .config import MAX_OUT

# --------------------------------------------------------------------------- utils

def clip(s: str, n: int = MAX_OUT) -> str:
    s = (s or "").strip()
    if len(s) <= n:
        return s
    h = int(n * 0.65)
    return s[:h] + f"\n[... {len(s) - n} chars truncated ...]\n" + s[-(n - h):]


def need(tool: str, cmd: str) -> str:
    return (f'if command -v {tool} >/dev/null 2>&1; then {cmd}; '
            f'else echo "[{tool} not installed in sandbox]"; fi')


def ere_escape(s: str) -> str:
    return re.sub(r"([\\.^$*+?()\[\]{}|])", r"\\\1", s)


# --------------------------------------------------------------------------- flag scanner

def web_lookup(query: str, n: int = 5) -> str:
    """Quickly look up references, write-ups, and technique docs via DuckDuckGo HTML without an API key.
    Runs on the host, so it does not depend on the challenge sandbox's network access."""
    query = query.strip()[:200]
    if not query:
        return "[research error] empty query"
    try:
        r = requests.get("https://html.duckduckgo.com/html/", params={"q": query},
                         headers={"User-Agent": "Mozilla/5.0"}, timeout=15)
    except requests.RequestException as exc:
        return f"[research error] {exc}"
    if not r.ok:
        return f"[research error] HTTP {r.status_code}"
    import html as _html
    titles = re.findall(r'class="result__a"[^>]*>(.*?)</a>', r.text, re.S)
    snips = re.findall(r'class="result__snippet"[^>]*>(.*?)</a>', r.text, re.S)
    strip = lambda s: _html.unescape(re.sub(r"<[^>]+>", "", s)).strip()
    rows = []
    for t, s in list(zip(titles, snips))[:n]:
        rows.append(f"- {strip(t)}\n  {clip(strip(s), 220)}")
    return f"[research results for: {query}]\n" + ("\n".join(rows) if rows else "(no results)")

