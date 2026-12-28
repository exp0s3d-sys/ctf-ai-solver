from __future__ import annotations

import os
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"


def load_env() -> None:
    """Load KEY=VALUE entries from the script's .env without overriding existing environment variables."""
    try:
        lines = ENV_FILE.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and v and k not in os.environ:
            os.environ[k] = v


def save_env(updates: dict) -> None:
    """Write or update keys in .env while preserving unrelated lines."""
    try:
        lines = ENV_FILE.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        lines = []
    done = set()
    for i, line in enumerate(lines):
        k = line.split("=", 1)[0].strip()
        if k in updates:
            lines[i] = f"{k}={updates[k]}"
            done.add(k)
    lines += [f"{k}={v}" for k, v in updates.items() if k not in done]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    gi = ROOT / ".gitignore"
    if (ROOT / ".git").exists():
        cur = gi.read_text(encoding="utf-8") if gi.exists() else ""
        if ".env" not in cur.split():
            gi.write_text(cur + ("\n" if cur and not cur.endswith("\n") else "") + ".env\n", encoding="utf-8")


load_env()
WORKSPACE = (ROOT / "shared_workspace").resolve()
REPORTS = (ROOT / "reports").resolve()
IMAGE = os.getenv("CTF_IMAGE", "ctf_sandbox")
HTTP_TIMEOUT = int(os.getenv("CTF_TIMEOUT", "120"))
MAX_TOKENS = int(os.getenv("CTF_MAX_TOKENS", "4096"))   # Some providers truncate longer responses at the default token limit,
                                                          # leaving Bash blocks unclosed and commands unparsable.
CMD_TIMEOUT = int(os.getenv("CTF_CMD_TIMEOUT", "240"))
MAX_OUT = int(os.getenv("CTF_MAX_OUT", "6000"))
EVID_MAX = int(os.getenv("CTF_EVID_MAX", "20000"))
MEM = os.getenv("CTF_MEM", "4g")
VOLCACHE = "ctf_vol_cache"          # volatility symbol cache (persistent)
REVIEW_EVERY = 4
LOW_GB = float(os.getenv("CTF_LOW_DISK_GB", "3"))          # Below this threshold, skip full extraction.
HUDDLE_EVERY = int(os.getenv("CTF_HUDDLE_EVERY", "3"))     # Hold a team discussion after this many unproductive steps (0 = off).
MANAGER_EVERY = int(os.getenv("CTF_MANAGER_EVERY", "3"))   # The manager intervenes every N steps; workers continue between reviews.
INSTALL_TIMEOUT = int(os.getenv("CTF_INSTALL_TIMEOUT", "180"))
STUCK_LIMIT = int(os.getenv("CTF_STUCK_LIMIT", "10"))      # Stop automatically after N steps without a note or flag candidate.
STATE_DIR = ROOT / "ctf_state"   # Resume unfinished challenges from their saved checkpoints.
KEEP_VOLUMES = os.getenv("CTF_KEEP_VOLUMES", "0") == "1"
PASS_GITHUB_TOKEN = os.getenv("CTF_PASS_GITHUB_TOKEN", "0") == "1"

PROVIDERS = {
    "gemini": {
        "name": "Gemini", "key": "GEMINI_API_KEY",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": os.getenv("GEMINI_MODEL", "gemini-3.5-flash"),
    },
    "groq": {
        "name": "Groq", "key": "GROQ_API_KEY",
        "base": "https://api.groq.com/openai/v1",
        "model": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
    },
    "openrouter": {
        "name": "OpenRouter", "key": "OPENROUTER_API_KEY",
        "base": "https://openrouter.ai/api/v1",
        "model": os.getenv("OPENROUTER_MODEL", "deepseek/deepseek-chat-v3-0324"),
    },
    "deepseek": {
        "name": "DeepSeek", "key": "DEEPSEEK_API_KEY",
        "base": "https://api.deepseek.com/v1",
        "model": os.getenv("DEEPSEEK_MODEL", "deepseek-chat"),
    },
    "openai": {
        "name": "OpenAI", "key": "OPENAI_API_KEY",
        "base": "https://api.openai.com/v1",
        "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
    },
}
PROVIDERS["cloudflare"] = {
    "name": "Cloudflare", "key": "CLOUDFLARE_API_TOKEN", "base": "",     # The URL is constructed from CLOUDFLARE_ACCOUNT_ID.
    "model": os.getenv("CLOUDFLARE_MODEL", "@cf/openai/gpt-oss-120b"),
}
# Gemini is disabled by default. Enable it with CTF_PROVIDERS=groq,cloudflare,openrouter,deepseek,openai,gemini.
ENABLED = [p.strip() for p in os.getenv("CTF_PROVIDERS", "groq,cloudflare,openrouter,deepseek,openai").split(",") if p.strip()]
WORKER_ORDER = os.getenv("CTF_WORKER_ORDER", "groq,cloudflare,openrouter,deepseek,openai").split(",")
REVIEW_ORDER = os.getenv("CTF_REVIEW_ORDER", "groq,cloudflare,openrouter,deepseek,openai").split(",")
DEAD: set[str] = set()   # providers that returned 401/403/404 are not retried

