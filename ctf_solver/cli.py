from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

from .agents import WORKERS, solve
from .config import (
    ENABLED, ENV_FILE, HUDDLE_EVERY, IMAGE, MANAGER_EVERY, PROVIDERS,
    REPORTS, ROOT, STATE_DIR, STUCK_LIMIT, WORKSPACE, save_env,
)
from .llm import DEAD, chat, provider_ready
from .recon import RECON
from .sandbox import (
    build_image, ctf_volumes, docker_ready, host_free_gb, image_exists, purge_volumes,
)

# --------------------------------------------------------------------------- CLI + menu

_CHECKED = False


def list_files() -> list[Path]:
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    return sorted(p for p in WORKSPACE.iterdir() if p.is_file())


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        raise SystemExit(0)


def have_keys() -> list[str]:
    return [pid for pid in ENABLED if provider_ready(pid)]


def enter_keys():
    import getpass
    print("\nEnter API keys. Press Enter to skip (existing keys are kept).")
    changed: dict[str, str] = {}
    for pid in ENABLED:
        c = PROVIDERS[pid]
        v = getpass.getpass(f"  {c['key']}: ").strip()
        if v:
            os.environ[c["key"]] = v
            changed[c["key"]] = v
            DEAD.discard(pid)
            COOLDOWN.pop(pid, None)
        if pid == "cloudflare" and os.getenv(c["key"]):
            a = input(f"  CLOUDFLARE_ACCOUNT_ID [{os.getenv('CLOUDFLARE_ACCOUNT_ID', '')}]: ").strip()
            if a:
                os.environ["CLOUDFLARE_ACCOUNT_ID"] = a
                changed["CLOUDFLARE_ACCOUNT_ID"] = a
    if changed and ask(f"\nSave these keys in {ENV_FILE.name} for future runs? [Y/n]: ").lower() != "n":
        save_env(changed)
        print(f"[+] Saved to {ENV_FILE} (this file contains secrets; do not share or upload it)")


def check_providers() -> list[str]:
    """Test each provider and show which provider will serve each agent."""
    print("\nAI providers (test):")
    ok: list[str] = []
    for pid in ENABLED:
        c = PROVIDERS[pid]
        if not provider_ready(pid):
            print(f"  {c['name']:<11} --    missing key ({c['key']}{' + CLOUDFLARE_ACCOUNT_ID' if pid == 'cloudflare' else ''})")
            continue
        DEAD.discard(pid)
        COOLDOWN.pop(pid, None)
        t0 = time.time()
        try:
            _, who = chat([pid], [{"role": "user", "content": "Reply with exactly: OK"}], 0)
            print(f"  {c['name']:<11} OK    {who}   ({time.time() - t0:.1f}s)")
            ok.append(pid)
        except RuntimeError as exc:
            print(f"  {c['name']:<11} FAIL  {str(exc).splitlines()[-1].strip()[:150]}")
    print("\nTeam assignment (first provider that works for each agent):")
    for a in ("manager",) + WORKERS:
        first = next((p.strip() for p in TEAM_ORDER[a] if p.strip() in ok), None)
        print(f"  {LABEL[a]:<13} -> {PROVIDERS[first]['name'] if first else 'NO PROVIDER'}")
    if len(ok) == 1:
        print(f"\n[!] Only {PROVIDERS[ok[0]]['name']} is available, so all agents will use the same model. "
              "Add another provider key (Cloudflare / OpenRouter / Groq / DeepSeek / OpenAI) to use different models.")
    return ok


def ensure_ready() -> bool:
    global _CHECKED
    if not docker_ready():
        print("\n[!] Docker is not running. Start Docker Desktop and try again.")
        return False
    if not image_exists():
        c = ask(f"\n[!] Image '{IMAGE}' is missing. Build it now? [1] Lite (smaller, faster) [2] Full [Enter] No: ")
        if c in ("1", "2"):
            build_image(full=(c == "2"))
        if not image_exists():
            return False
    if not have_keys():
        print("\n[!] No API key is configured.")
        enter_keys()
    if not have_keys():
        print("[!] At least one API key is required (Groq / Cloudflare / OpenRouter / DeepSeek / OpenAI).")
        return False
    if not _CHECKED:
        _CHECKED = True
        if not check_providers():
            print("[!] No provider is available. Check the configured keys.")
            _CHECKED = False
            return False
    return True


def choose_prefix(current: str) -> str:
    print("\nFlag format:")
    print("  [1] picoCTF{      [2] HTB{      [3] flag{      [4] THM{")
    print("  [5] Custom        [6] Unknown (auto-detect)")
    c = ask(f"Choice (Enter = keep '{current or 'auto'}'): ")
    return {"1": "picoCTF{", "2": "HTB{", "3": "flag{", "4": "THM{", "6": ""}.get(
        c, ask("Your prefix (e.g. CTF{): ") if c == "5" else current)


def confirm_web_target(url: str) -> bool:
    print(f'\n[!] Agents will have NETWORK access to this target: {url}')
    print("    Use this mode only for a CTF lab or instance you are authorized to test (HTB, picoCTF, TryHackMe, school lab, etc.).")
    print("    Do not target public websites or systems without authorization.")
    return ask("    Are you authorized to test this CTF target? [y/N]: ").lower() == "y"


def run_targets(targets: list[Path], prefix: str, desc: str, steps: int, kind: str | None, url: str = "",
                 combo_target: Path | None = None):
    if url and not confirm_web_target(url):
        print("[!] Cancelled.")
        return []
    results = []
    jobs = [(combo_target, url)] if url else [(t, "") for t in targets]
    for t, u in jobs:
        try:
            results.append(solve(t, prefix, desc, steps, kind, url=u))
        except KeyboardInterrupt:
            print("\n[!] Cancelled (Ctrl+C) - returning to the menu.")
            break
        except Exception as exc:
            # Never let one bad target (corrupt file, docker crash mid-run, ...) take down the whole --all batch
            # or the menu loop. The per-step safety net inside solve() already catches most things; this is the
            # last line of defense so a failure on target N still lets target N+1 (or the menu) run normally.
            name = t.name if t is not None else (u or "target")
            print(f"\n[!] '{name}' failed with an unexpected error ({type(exc).__name__}: {str(exc)[:200]}) - skipping.")
            results.append({"file": name, "kind": "error", "flag": ""})
    if len(results) > 1:
        print("\n" + "=" * 68 + "\nSUMMARY\n" + "=" * 68)
        for r in results:
            print(f"  {r['file']:<35} {r['kind']:<8} {r['flag'] or 'NOT FOUND'}")
    return results


# ---- storage

def find_vhdx() -> list[Path]:
    base = os.getenv("LOCALAPPDATA")
    if not base:
        return []
    try:
        return sorted((Path(base) / "Docker").rglob("*.vhdx"))
    except OSError:
        return []


def compact_help():
    files = find_vhdx()
    path = str(files[0]) if files else r"%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx"
    print(f"""
Prune/delete frees space inside Docker, but Windows will not reclaim it automatically (the .vhdx file stays the same size).
To reclaim the space in Windows:
  1. First run [1] + [2] (or [3]) from this menu.
  2. Quit Docker Desktop (tray icon -> Quit), then run in Command Prompt:   wsl --shutdown
  3. In PowerShell *as Administrator*, use either option:
       Optimize-VHD -Path "{path}" -Mode Full          (requires Hyper-V)
     or use diskpart (also works on Windows Home):
       diskpart
       select vdisk file="{path}"
       attach vdisk readonly
       compact vdisk
       detach vdisk
       exit
  4. Restart Docker Desktop.
Tip: Docker Desktop > Settings > Resources > Disk image location: move it to another drive (such as D:) if available.""")


def storage_menu():
    while True:
        print(f"\n--- STORAGE & CLEANUP ---   Windows free space: {host_free_gb():.1f} GB")
        if docker_ready():
            subprocess.run(["docker", "system", "df"])
            vols = ctf_volumes()
            print(f"  ctfout_* volumes (extracted files): {len(vols)}")
        for p in find_vhdx():
            try:
                print(f"  Docker disk file: {p}  ({p.stat().st_size / 2**30:.1f} GB on Windows)")
            except OSError:
                pass
        print("""
  [1] Delete extracted-files volumes (ctfout_*)               (safe)
  [2] Clean build cache + dangling images                     (safe)
  [3] DEEP clean: docker system prune -a --volumes            (removes all images; rebuild afterward)
  [4] Reclaim disk space in Windows (compact VHDX)
  [0] Back""")
        c = ask("Choice: ")
        if c == "1":
            print(f"[+] Removed {purge_volumes()} volume(s).")
        elif c == "2":
            subprocess.run(["docker", "builder", "prune", "-f"])
            subprocess.run(["docker", "image", "prune", "-f"])
        elif c == "3":
            if ask("Are you sure? This removes all images (including ctf_sandbox) and volumes. [y/N]: ").lower() == "y":
                subprocess.run(["docker", "system", "prune", "-a", "--volumes", "-f"])
        elif c == "4":
            compact_help()
        elif c == "0":
            return


# ---- menus

def settings_menu(cfg: dict):
    while True:
        print(f"\n--- SETTINGS ---\n  [1] Flag prefix : {cfg['prefix'] or 'auto'}\n  [2] Max steps : {cfg['steps'] if cfg['steps'] > 0 else 'unlimited'}  (the team stops when it finds a flag or gets stuck)\n"
              f"  [3] API keys    : {', '.join(have_keys()) or 'none'}\n  [4] Save prefix + steps as default (.env)\n  [5] Delete saved keys (.env)\n  [0] Back")
        c = ask("Choice: ")
        if c == "1":
            cfg["prefix"] = choose_prefix(cfg["prefix"])
        elif c == "2":
            v = ask("Maximum steps (safety limit; 60 is enough for most challenges, 0 = unlimited): ")
            if v.isdigit() and int(v) >= 0:
                cfg["steps"] = int(v)
        elif c == "3":
            enter_keys()
        elif c == "4":
            save_env({"CTF_PREFIX": cfg["prefix"], "CTF_STEPS": str(cfg["steps"])})
            print("[+] Saved.")
        elif c == "5":
            if ask("Are you sure? This deletes .env and its saved keys. [y/N]: ").lower() == "y":
                try:
                    ENV_FILE.unlink()
                    print("[+] .env deleted (keys remain in this session until the script exits).")
                except OSError:
                    print("[!] No .env file was found.")
        elif c == "0":
            return


def menu():
    cfg = {"prefix": os.getenv("CTF_PREFIX", ""), "steps": int(os.getenv("CTF_STEPS", "60") or 60)}
    while True:
        free = host_free_gb()
        print("\n" + "=" * 68 + "\n              CTF AUTO-SOLVER v2  -  AI TEAM\n" + "=" * 68)
        print(f"  Keys: {', '.join(have_keys()) or 'none'}  |  Prefix: {cfg['prefix'] or 'auto'}  |  Steps: {cfg['steps'] if cfg['steps'] > 0 else 'unlimited'}  |  Free disk: {free:.1f} GB")
        if free < LOW_GB:
            print(f"  [!] Low disk space (< {LOW_GB:g} GB): use [7] Storage & cleanup")
        print("""
  [1] Solve a challenge        (choose a file from shared_workspace)
  [2] Solve ALL challenges
  [3] Settings                 (flag prefix, steps, API keys)
  [4] Build / update Docker image   (Lite = smaller / Full = complete)
  [5] Show reports folder
  [6] Test AI providers        (Groq / Cloudflare / OpenRouter / DeepSeek / OpenAI)
  [7] Storage & cleanup        (Docker disk space)
  [8] Web / Pwn challenge      (URL or host:port - web pentest or remote binary exploitation)
  [0] Quit
""")
        c = ask("Choice: ")
        if c == "0":
            return
        if c == "3":
            settings_menu(cfg)
        elif c == "4":
            if docker_ready():
                build_image(full=(ask("[1] Lite (smaller, faster)   [2] Full: ") == "2"))
            else:
                print("[!] Docker is not running.")
        elif c == "5":
            REPORTS.mkdir(parents=True, exist_ok=True)
            print(f"\n{REPORTS}")
            for p in sorted(REPORTS.iterdir()):
                print("  -", p.name)
            if hasattr(os, "startfile"):
                os.startfile(REPORTS)  # type: ignore[attr-defined]
        elif c == "6":
            if not have_keys():
                enter_keys()
            check_providers()
        elif c == "7":
            storage_menu()
        elif c == "8":
            if not ensure_ready():
                continue
            url = ask("Target: URL (http://10.10.1.5:8080) or pwn/nc host:port (10.10.1.5:1337): ").strip()
            if not url:
                continue
            combo_target = None
            if "://" not in url:   # pwn-style target -> optionally attach a local binary from shared_workspace
                files = list_files()
                if files:
                    print("\nOptional local binary from shared_workspace:")
                    print("  [0] None (remote only)")
                    for i, p in enumerate(files, 1):
                        print(f"  [{i}] {p.name}")
                    s = ask("Choice: ")
                    if s.isdigit() and 1 <= int(s) <= len(files):
                        combo_target = files[int(s) - 1]
            if not cfg["prefix"]:
                cfg["prefix"] = choose_prefix(cfg["prefix"])
            desc = ask("Challenge description or hint (Enter to skip): ")
            run_targets([], cfg["prefix"], desc, cfg["steps"], None, url=url, combo_target=combo_target)
            ask("\nPress Enter to return to the menu ...")
        elif c in ("1", "2"):
            files = list_files()
            if not files:
                print(f"\n[!] shared_workspace is empty: {WORKSPACE}\n    Add a challenge file there and try again.")
                continue
            if not ensure_ready():
                continue
            if c == "2":
                targets = files
            else:
                print(f"\nFiles in {WORKSPACE}:")
                for i, p in enumerate(files, 1):
                    print(f"  [{i}] {p.name}  ({p.stat().st_size:,} bytes)")
                s = ask("\nNumber (0 = back): ")
                if not s.isdigit() or not (1 <= int(s) <= len(files)):
                    continue
                targets = [files[int(s) - 1]]
            if not cfg["prefix"]:
                cfg["prefix"] = choose_prefix(cfg["prefix"])
            desc = ask("Challenge description or hint (Enter to skip): ") if c == "1" else ""
            run_targets(targets, cfg["prefix"], desc, cfg["steps"], None)
            ask("\nPress Enter to return to the menu ...")


def main():
    ap = argparse.ArgumentParser(description="CTF Auto-Solver v2 (AI team)")
    ap.add_argument("files", nargs="*", help="file names inside shared_workspace/ (no arguments opens the menu)")
    ap.add_argument("--all", action="store_true", help="solve every file in shared_workspace/")
    ap.add_argument("--flag", help='flag prefix, e.g. "picoCTF{"')
    ap.add_argument("--desc", help="challenge description / hint")
    ap.add_argument("--steps", type=int, default=60, help="safety ceiling on steps; the team stops on its own when it finds the flag or gets stuck (default 60)")
    ap.add_argument("--url", help="CTF target: a web URL (http://10.10.1.5:8080) or a pwn host:port (10.10.1.5:1337) - enables network for this challenge")
    ap.add_argument("--type", choices=list(RECON), help="force the type")
    ap.add_argument("--build", action="store_true", help="build the Docker sandbox image (lite) and exit")
    ap.add_argument("--full", action="store_true", help="with --build: full image (more tools, bigger)")
    ap.add_argument("--check", action="store_true", help="test the AI providers and exit")
    args = ap.parse_args()

    if not (args.files or args.all or args.build or args.check or args.url):
        return menu()

    print("\n" + "=" * 68 + "\n              CTF AUTO-SOLVER v2  -  AI TEAM\n" + "=" * 68)
    if args.check:
        check_providers()
        return
    if not docker_ready():
        print("[!] Docker is not running. Start Docker Desktop and try again.")
        raise SystemExit(4)
    if args.build:
        build_image(full=args.full)
        return
    if not image_exists():
        print(f"[!] Image '{IMAGE}' is missing. Run: python {Path(__file__).name} --build")
        raise SystemExit(4)
    if not have_keys():
        print("[!] At least one API key is required: GROQ_API_KEY / CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID / OPENROUTER_API_KEY / DEEPSEEK_API_KEY / OPENAI_API_KEY")
        raise SystemExit(2)
    check_providers()
    if args.url:
        run_targets([], args.flag or "", args.desc or "", args.steps, args.type, url=args.url)
        return
    files = list_files()
    targets = files if args.all else []
    for n in args.files:
        p = (WORKSPACE / n).resolve()
        if p.parent != WORKSPACE or not p.is_file():
            print(f"[!] Not found in shared_workspace: {n}")
            raise SystemExit(3)
        targets.append(p)
    run_targets(targets, args.flag or "", args.desc or "", args.steps, args.type)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Cancelled.")
        raise SystemExit(130)
