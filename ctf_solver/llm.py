from __future__ import annotations

import os
import re
import threading
import time

import requests

from .config import DEAD, HTTP_TIMEOUT, MAX_TOKENS, PROVIDERS

# --------------------------------------------------------------------------- LLM

USAGE: dict[str, int] = {}          # Number of calls per provider/model.
COOLDOWN: dict[str, float] = {}     # provider with a long rate limit; skip it temporarily
_OR_TRIED: set[str] = set()
_CF_TRIED: set[str] = set()
_PACE_LOCK = {pid: threading.Lock() for pid in PROVIDERS}
_LAST_CALL: dict[str, float] = {}
MIN_GAP = float(os.getenv("CTF_MIN_GAP", "2.0"))   # Minimum delay between calls to the same provider to avoid rate limits.
CF_MODELS = ["@cf/openai/gpt-oss-120b", "@cf/meta/llama-4-scout-17b-16e-instruct",
             "@cf/qwen/qwen2.5-coder-32b-instruct", "@cf/meta/llama-3.3-70b-instruct-fp8-fast"]


def provider_ready(pid: str) -> bool:
    cfg = PROVIDERS.get(pid)
    if not cfg or pid not in ENABLED or not os.getenv(cfg["key"]):
        return False
    return pid != "cloudflare" or bool(os.getenv("CLOUDFLARE_ACCOUNT_ID"))


def _pace(pid: str):
    with _PACE_LOCK[pid]:
        wait = MIN_GAP - (time.time() - _LAST_CALL.get(pid, 0))
        if wait > 0:
            time.sleep(wait)
        _LAST_CALL[pid] = time.time()


def openrouter_next_model(current: str) -> str:
    """OpenRouter: if a model is no longer free (402/404), automatically try another :free model."""
    _OR_TRIED.add(current)
    try:
        data = requests.get("https://openrouter.ai/api/v1/models", timeout=20).json().get("data", [])
    except Exception:
        return ""
    ids = [str(m.get("id", "")) for m in data if str(m.get("id", "")).endswith(":free")]
    for pref in ("deepseek-chat", "deepseek-r1", "qwen3", "gpt-oss", "llama-3.3-70b", "qwen-2.5", "gemma-3", "mistral"):
        for i in ids:
            if pref in i and i not in _OR_TRIED:
                return i
    return next((i for i in ids if i not in _OR_TRIED), "")


def cloudflare_next_model(current: str) -> str:
    _CF_TRIED.add(current)
    return next((m for m in CF_MODELS if m not in _CF_TRIED), "")


def chat(order: list[str], messages: list[dict], temperature: float = 0.1) -> tuple[str, str]:
    errors = []
    for pid in order:
        pid = pid.strip()
        cfg = PROVIDERS.get(pid)
        if not cfg or pid in DEAD or COOLDOWN.get(pid, 0) > time.time() or not provider_ready(pid):
            continue
        key = os.getenv(cfg["key"])
        if pid == "cloudflare":
            url = (f"https://api.cloudflare.com/client/v4/accounts/{os.getenv('CLOUDFLARE_ACCOUNT_ID')}"
                   "/ai/v1/chat/completions")
        else:
            url = cfg["base"].rstrip("/") + "/chat/completions"
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        if pid == "openrouter":
            headers["HTTP-Referer"] = "https://localhost/ctf-solver"
            headers["X-Title"] = "CTF Auto-Solver"
        attempt = 0
        while attempt < 3:
            attempt += 1
            payload = {"model": cfg["model"], "temperature": temperature, "messages": messages, "max_tokens": MAX_TOKENS}
            _pace(pid)
            try:
                r = requests.post(url, headers=headers, json=payload, timeout=(15, HTTP_TIMEOUT))
            except requests.RequestException as exc:
                errors.append(f"{cfg['name']}: network error {exc}")
                time.sleep(2)
                continue
            if r.status_code == 429 or r.status_code >= 500:
                try:
                    wait = float(r.headers.get("retry-after", 0)) or 8 * attempt
                except ValueError:
                    wait = 8 * attempt
                errors.append(f"{cfg['name']}: HTTP {r.status_code} (rate limit / server)")
                if wait > 60:            # quota twil (ex: daily) -> khllih y-rtah w dwi b providers khrin
                    COOLDOWN[pid] = time.time() + min(wait, 3600)
                    break
                if attempt < 3:
                    time.sleep(min(wait, 45))
                continue
            low = r.text.lower()
            # OpenRouter: 402 means the model requires credits; try a :free model.
            if pid == "openrouter" and (r.status_code == 402 or (r.status_code in (400, 404) and "model" in low)):
                nxt = openrouter_next_model(cfg["model"])
                if nxt:
                    print(f"    [i] OpenRouter model '{cfg['model']}' unavailable (HTTP {r.status_code}); switching to '{nxt}'")
                    cfg["model"] = nxt
                    attempt -= 1
                    continue
            if pid == "cloudflare" and r.status_code in (400, 404) and "model" in low:
                nxt = cloudflare_next_model(cfg["model"])
                if nxt:
                    print(f"    [i] Cloudflare model '{cfg['model']}' unavailable -> switching to '{nxt}'")
                    cfg["model"] = nxt
                    attempt -= 1
                    continue
            if r.status_code in (401, 402, 403, 404):
                DEAD.add(pid)
                errors.append(f"{cfg['name']}: HTTP {r.status_code} (disabled) {r.text[:200]}")
                break
            if not r.ok:
                errors.append(f"{cfg['name']}: HTTP {r.status_code} {r.text[:200]}")
                break
            try:
                txt = (r.json()["choices"][0]["message"].get("content") or "").strip()
            except (ValueError, KeyError, IndexError, TypeError):
                errors.append(f"{cfg['name']}: bad response")
                break
            txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.S).strip()
            if txt:
                label = f"{cfg['name']}/{cfg['model'].split('/')[-1]}"
                USAGE[label] = USAGE.get(label, 0) + 1
                return txt, label
            errors.append(f"{cfg['name']}: empty reply")
            break
    raise RuntimeError("All LLM providers failed / unavailable:\n  " + "\n  ".join(errors or ["no provider available (missing key, disabled or cooling down)"]))


