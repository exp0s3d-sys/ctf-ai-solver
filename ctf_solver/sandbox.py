from __future__ import annotations

import atexit
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path

from . import config
from .config import (
    CMD_TIMEOUT, EVID_MAX, IMAGE, INSTALL_TIMEOUT, KEEP_VOLUMES,
    LOW_GB, MEM, ROOT, VOLCACHE, WORKSPACE,
)
from .flags import Flags
from .utils import clip

# --------------------------------------------------------------------------- docker sandbox

def host_free_gb() -> float:
    """Return the available space on the Windows user and project drives."""
    vals = []
    for p in (Path.home().anchor or "/", str(ROOT)):
        try:
            vals.append(shutil.disk_usage(p).free / 2**30)
        except OSError:
            pass
    return min(vals) if vals else 999.0


def ctf_volumes() -> list[str]:
    p = subprocess.run(["docker", "volume", "ls", "-q", "--filter", "name=ctfout_"], capture_output=True, text=True)
    return [v for v in p.stdout.split() if v.startswith("ctfout_")]


def purge_volumes(keep: str = "") -> int:
    n = 0
    for v in ctf_volumes():
        if v != keep:
            subprocess.run(["docker", "volume", "rm", "-f", v], capture_output=True)
            n += 1
    return n


TOOL_PKG = {
    "mmls": "sleuthkit", "fls": "sleuthkit", "icat": "sleuthkit", "blkls": "sleuthkit",
    "fsstat": "sleuthkit", "tsk_recover": "sleuthkit", "r2": "radare2", "rabin2": "radare2",
    "exiftool": "libimage-exiftool-perl", "7z": "p7zip-full", "searchsploit": "exploitdb",
}
TOOL_PIP = {"vol": "volatility3", "volatility3": "volatility3", "pwn": "pwntools", "pwntools": "pwntools", "ropper": "ropper"}
TOOL_GEM = {"zsteg": "zsteg", "seccomp-tools": "seccomp-tools", "one_gadget": "one_gadget"}
NEVER_AUTO = {"sudo", "mount", "umount", "losetup", "docker", "systemctl", "service", "apt", "apt-get"}
MISSING_TOOL_RE = re.compile(r"(?:bash:\s*(?:line\s*\d+:\s*)?|/bin/sh:\s*\d+:\s*|sh:\s*\d+:\s*)?([A-Za-z0-9_.+-]{2,30}):\s*command not found")
MODULE_RE = re.compile(r"ModuleNotFoundError: No module named \x27([\w.]+)\x27")


def extract_missing(text: str) -> list[str]:
    """Read command output and identify missing tools or modules."""
    names = ({m.group(1) for m in MISSING_TOOL_RE.finditer(text)}
             | {m.group(1).split(".")[0] for m in MODULE_RE.finditer(text)})
    return [n for n in names if n and n not in NEVER_AUTO]


def auto_install_for(box: "Box", name: str) -> str:
    """Choose apt, pip, or gem for a tool and pass the installation to Box.install_tool()."""
    if name in TOOL_PIP:
        return box.install_tool(TOOL_PIP[name], manager="pip")
    if name in TOOL_GEM:
        return box.install_tool(TOOL_GEM[name], manager="gem")
    return box.install_tool(TOOL_PKG.get(name, name), manager="apt")


class Box:
    """Docker sandbox: /work = workspace (read-only), /out = volume rw par challenge."""

    def __init__(self, target: Path | None, flags: Flags, url: str = "", fresh: bool = True):
        self.target = target
        self.flags = flags
        self.url = url.strip()
        self.host, self.port = ("", "")
        if self.url and "://" not in self.url and ":" in self.url:
            h, _, p = self.url.rpartition(":")
            if p.isdigit():
                self.host, self.port = h, p
        if target is not None:
            self.t = "/work/" + target.relative_to(WORKSPACE).as_posix()
            name = target.name
            self.file_out = "LIVE REMOTE TARGET (network enabled this challenge only)" if self.url else ""
        elif self.url:
            self.t = self.url
            name = re.sub(r"^\w+://", "", self.url)
            self.file_out = "WEB/PWN TARGET (CTF instance, network enabled for this challenge only)"
        else:
            self.t, name, self.file_out = "", "target", ""
        self.vol = "ctfout_" + re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:60]
        self.evidence: list[tuple[str, str]] = []
        self.profile = os.getenv("CTF_DOCKER_PROFILE") or "session"
        self.image = IMAGE
        self.image_dirty = False
        self.cname = None
        self.last_err = ""
        self.auto_installed: set[str] = set()
        self.auto_install_fails: set[str] = set()
        stale = subprocess.run(["docker", "ps", "-aq", "--filter", "name=ctf_session_"], capture_output=True, text=True)
        for cid in stale.stdout.split():
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
        atexit.register(self.close)
        self.low_disk = host_free_gb() < LOW_GB
        if self.low_disk:
            print(f"[!] Low disk space ({host_free_gb():.1f} GB); skipping full extraction (tsk_recover / qemu convert).")
        if fresh:
            if not KEEP_VOLUMES:
                n = purge_volumes(self.vol)
                if n:
                    print(f"[*] Removed {n} old extraction volume(s) to free space.")
            subprocess.run(["docker", "volume", "rm", "-f", self.vol], capture_output=True)
        else:
            print(f"[i] Resume: reusing files already extracted to volume '{self.vol}'.")
        subprocess.run(["docker", "volume", "create", self.vol], capture_output=True)   # No-op if it already exists; this does not delete it.
        subprocess.run(["docker", "volume", "create", VOLCACHE], capture_output=True)

    # Docker profiles: if one does not work on this PC, the self-test tries the next one.
    PROFILES = ("session", "session_plain", "strict", "nowrap", "plain", "minimal", "bindmount")

    def _args(self, name: str, cmd: str, timeout: int, net: bool, profile: str, image: str | None = None) -> list[str]:
        image = image or self.image
        base = ["docker", "run", "--rm", "--name", name, "--network", "bridge" if net else "none"]
        hard = ["--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
                "--cap-add", "SYS_PTRACE",   # Required by gdb/strace/ltrace/frida for dynamic binary analysis.
                "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", MEM]
        ro = f"{WORKSPACE}:/work:ro"
        mounts = ["-v", ro, "-v", f"{self.vol}:/out", "-v", f"{VOLCACHE}:/root/.cache/volatility3"]
        env = ["-w", "/out", "-e", f"T={self.t}", "-e", "OUT=/out", "-e", f"FRE={self.flags.ere}"]
        if self.url:
            env += ["-e", f"REMOTE={self.url}"]
            if self.host:
                env += ["-e", f"HOST={self.host}", "-e", f"PORT={self.port}"]
        if config.PASS_GITHUB_TOKEN and os.getenv("GITHUB_TOKEN"):
            env += ["-e", f"GITHUB_TOKEN={os.getenv('GITHUB_TOKEN')}"]
        wrap = ["timeout", "-k", "5", str(timeout)]
        tail = ["bash", "-c", cmd]
        if profile == "strict":
            return base + hard + mounts + env + [image] + wrap + tail
        if profile == "nowrap":
            return base + hard + mounts + env + [image] + tail
        if profile == "plain":
            return base + mounts + env + [image] + tail
        if profile == "minimal":
            return base + ["-v", ro, "-v", f"{self.vol}:/out"] + env + [image] + tail
        host = ROOT / "ctf_out" / re.sub(r"[^A-Za-z0-9_.-]", "_", self.target.name)
        host.mkdir(parents=True, exist_ok=True)
        return base + ["-v", ro, "-v", f"{host}:/out"] + env + [image] + tail

    def _start_session(self) -> bool:
        """Keep one container running for the challenge and use docker exec for commands."""
        if self.cname:
            return True
        name = "ctf_session_" + uuid.uuid4().hex[:8]
        args = ["docker", "run", "-d", "--rm", "--name", name, "--network", "bridge" if self.url else "none"]
        if self.profile == "session":
            args += ["--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
                     "--cap-add", "SYS_PTRACE",
                     "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", MEM]
        args += ["-v", f"{WORKSPACE}:/work:ro", "-v", f"{self.vol}:/out", "-v", f"{VOLCACHE}:/root/.cache/volatility3",
                 "-w", "/out", "-e", "OUT=/out", "-e", f"FRE={self.flags.ere}"]
        if self.url:
            args += ["-e", f"REMOTE={self.url}"]
            if self.host:
                args += ["-e", f"HOST={self.host}", "-e", f"PORT={self.port}"]
        if config.PASS_GITHUB_TOKEN and os.getenv("GITHUB_TOKEN"):
            args += ["-e", f"GITHUB_TOKEN={os.getenv('GITHUB_TOKEN')}"]
        args += [self.image, "sleep", "infinity"]
        try:
            p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.last_err = str(exc)
            return False
        if p.returncode != 0:
            self.last_err = (p.stderr or p.stdout or "")[:400]
            return False
        self.cname = name
        return True

    def close(self):
        if self.cname:
            subprocess.run(["docker", "rm", "-f", self.cname], capture_output=True)
            self.cname = None

    def cleanup_image(self):
        """Remove the temporary image after the challenge if an agent added tools to it."""
        if self.image_dirty and self.image != IMAGE:
            subprocess.run(["docker", "rmi", "-f", self.image], capture_output=True)
            self.image_dirty = False

    def install_tool(self, pkg: str, manager: str = "apt") -> str:
        """Install a missing tool requested by an agent or detected from command output.
        Network is enabled only for installation; the image is committed and the session restarts with it.
        The temporary image is removed after the challenge to free disk space."""
        pkg = re.sub(r"[^a-z0-9.+_\-]", "", pkg.lower())[:40]
        if not pkg:
            return "[install error] empty package name"
        print(f"    [install] {manager} install {pkg}  (network enabled for this step only)")
        tmp = "ctf_inst_" + uuid.uuid4().hex[:8]
        try:
            run = subprocess.run(["docker", "run", "-d", "--name", tmp, "--network", "bridge", self.image,
                                  "sleep", "600"], capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", tmp], capture_output=True)
            return f"[install error] timed out starting installer container for '{pkg}' (install skipped, team continues)"
        except OSError as exc:
            return f"[install error] could not start installer container: {exc}"
        if run.returncode != 0:
            return f"[install error] could not start installer container: {run.stderr[:300]}"
        try:
            if manager == "pip":
                cmd = f"pip3 install --no-cache-dir --break-system-packages {pkg} 2>&1 | tail -25"
            elif manager == "gem":
                # The lite image has no ruby/gem at all: bootstrap it first (no-op, fast, if already present).
                cmd = (f"command -v gem >/dev/null 2>&1 || (apt-get update -qq 2>&1 | tail -3 && "
                       f"apt-get install -y --no-install-recommends ruby ruby-dev build-essential 2>&1 | tail -10); "
                       f"gem install --no-document {pkg} 2>&1 | tail -25")
            else:
                cmd = (f"apt-get update -qq 2>&1 | tail -5 && apt-get install -y --no-install-recommends {pkg} 2>&1 | tail -25 "
                       f"&& command -v {pkg} || true")
            # NEVER let a hung apt mirror / slow pip index crash the whole run: an uncaught TimeoutExpired here used to
            # propagate all the way up and kill the process (losing everything not yet checkpointed). Always degrade to
            # a normal "[install FAILED]" string instead so the team just tries a different approach and keeps going.
            try:
                p = subprocess.run(["docker", "exec", tmp, "bash", "-c", cmd],
                                   capture_output=True, text=True, timeout=INSTALL_TIMEOUT)
            except subprocess.TimeoutExpired:
                return clip(f"[install FAILED for '{pkg}' via {manager}] timed out after {INSTALL_TIMEOUT}s "
                            "(mirror/network too slow - try a different tool/approach)", 500)
            except OSError as exc:
                return clip(f"[install error] docker exec failed: {exc}", 500)
            out = (p.stdout or "") + (p.stderr or "")
            fail_markers = ("Unable to locate package", "E: Unable to", "ERROR: No matching distribution",
                            "ERROR: Could not find a version", "could not find a valid gem")
            if p.returncode != 0 or any(mk in out for mk in fail_markers):
                return clip(f"[install FAILED for '{pkg}' via {manager}]\n{out}", 1500)
            try:
                commit = subprocess.run(["docker", "commit", tmp, f"ctf_sandbox_live_{uuid.uuid4().hex[:8]}"],
                                        capture_output=True, text=True, timeout=120)
            except subprocess.TimeoutExpired:
                return clip(f"[install error] '{pkg}' installed but 'docker commit' timed out - sandbox image unchanged, "
                            "re-INSTALL will try again.", 500)
            except OSError as exc:
                return clip(f"[install error] docker commit failed: {exc}", 500)
            new_img = commit.stdout.strip()
            if commit.returncode != 0 or not new_img:
                return clip(f"[install error] commit failed: {commit.stderr[:300]}", 800)
            old_img = self.image if self.image != IMAGE else None
            self.close()      # had l-session container khdam b l-image l-9dima, khasso yrestarti
            self.image = new_img
            self.image_dirty = True
            if old_img:
                subprocess.run(["docker", "rmi", "-f", old_img], capture_output=True)   # ma n-khliwch images zayda
            return clip(f"[install OK] '{pkg}' installed. Sandbox restarted with the updated image.\n{out[-500:]}", 1500)
        finally:
            subprocess.run(["docker", "rm", "-f", tmp], capture_output=True)


    def _exec(self, cmd: str, timeout: int, net: bool) -> tuple[int, str, str]:
        prof = self.profile
        if prof.startswith("session"):
            if not net:
                if not self._start_session():
                    return 125, "", f"[session container failed to start] {self.last_err}"
                args = ["docker", "exec", "-e", f"T={self.t}", "-w", "/out", self.cname,
                        "timeout", "-k", "5", str(timeout), "bash", "-c", cmd]
                try:
                    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=timeout + 45)
                    return p.returncode, p.stdout or "", p.stderr or ""
                except subprocess.TimeoutExpired:
                    return 124, "", f"[TIMEOUT after {timeout}s]"
                except OSError as exc:
                    return 127, "", f"[docker error: {exc}]"
            prof = "strict" if prof == "session" else "plain"     # Commands that need network access (such as Volatility symbol downloads) use a one-shot container.
        name = "ctf_" + uuid.uuid4().hex[:10]
        args = self._args(name, cmd, timeout, net, prof)
        try:
            p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=timeout + 45)
            return p.returncode, p.stdout or "", p.stderr or ""
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "kill", name], capture_output=True)
            return 124, "", f"[TIMEOUT after {timeout}s]"
        except OSError as exc:
            return 127, "", f"[docker error: {exc}]"

    def selftest(self) -> bool:
        """Verify that the sandbox returns output before starting the agents."""
        checks = []
        if self.target is not None:
            checks.append('ls -l "$T" 2>&1 | head -3')
            checks.append('for t in mmls fls tsk_recover tshark vol r2 binwalk 7z git; do command -v $t >/dev/null 2>&1 || echo "missing:$t"; done')
        if self.url:
            if "://" in self.url:
                checks.append('(curl -sI --max-time 10 "$T" 2>&1 | head -5 || echo "[curl could not reach $T]")')
                checks.append('for t in curl git python3; do command -v $t >/dev/null 2>&1 || echo "missing:$t"; done')
            else:
                checks.append('(exec 3<>/dev/tcp/$HOST/$PORT && echo "[connected to $HOST:$PORT]" || echo "[could not open $HOST:$PORT]") 2>&1')
                checks.append('for t in python3 gdb; do command -v $t >/dev/null 2>&1 || echo "missing:$t"; done')
                checks.append('python3 -c "import pwn" 2>&1 | grep -q Error && echo "missing:pwn" || true')
        cmd = "echo SANDBOX_OK; " + "; ".join(checks)
        forced = os.getenv("CTF_DOCKER_PROFILE")
        last = ""
        for prof in ([forced] if forced else self.PROFILES):
            self.close()
            self.profile = prof
            rc, out, err = self._exec(cmd, 90, False)
            if "SANDBOX_OK" in out:
                print(f"[+] Sandbox OK (docker profile: {prof})")
                miss = re.findall(r"missing:(\S+)", out)
                if miss:
                    print(f"    [!] Missing tools in image '{IMAGE}': {', '.join(miss)}  ->  use menu [4] to build")
                if "No such file" in out:
                    print(f"    [!] File is not visible in /work: {out.splitlines()[1] if len(out.splitlines()) > 1 else ''}")
                    return False
                return True
            last = f"profile={prof} exit={rc}\n  STDOUT: {out[:400]!r}\n  STDERR: {err[:600]!r}"
            print(f"[!] Sandbox test failed (profile '{prof}', exit {rc}); trying another profile")
        print("\n[!] The sandbox returned no output. Last attempt:\n  " + last)
        print("\nRun these commands in PowerShell and share the output:")
        print(f'  docker run --rm {IMAGE} bash -c "echo OK; which mmls tshark"')
        print(f'  docker image inspect {IMAGE} --format "{{{{.Config.Entrypoint}}}} {{{{.Config.Cmd}}}}"')
        return False

    def run(self, cmd: str, timeout: int | None = None, net: bool = False, label: str = "") -> str:
        timeout = timeout or CMD_TIMEOUT
        rc, out, err = self._exec(cmd, timeout, net)
        text = out + (("\n" + err) if err else "")
        if rc == 124 and "[TIMEOUT" not in text:
            text += "\n[command timed out]"
        self.flags.scan(text[:3_000_000], label or cmd[:60], cmd=cmd)
        if not text.strip():
            text = f"[exit {rc}, no output]"
        return clip(text)

    def step(self, title: str, cmd: str, timeout: int | None = None, net: bool = False) -> str:
        print(f"    [+] {title}")
        out = self.run(cmd, timeout, net, label=title)
        self.evidence.append((title, out))
        return out

    def evidence_text(self) -> str:
        txt = "\n".join(f"\n===== {t} =====\n{o or '[no output]'}" for t, o in self.evidence)
        return clip(txt, EVID_MAX)


def docker_ready() -> bool:
    try:
        p = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                           capture_output=True, text=True, timeout=25)
        return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def image_exists() -> bool:
    p = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True)
    return p.returncode == 0


def build_image(full: bool = False):
    dockerfile = ROOT / "Dockerfile"
    if not dockerfile.is_file():
        raise FileNotFoundError(f"Dockerfile not found at {dockerfile}")
    print(f"[*] Building Docker image '{IMAGE}' ({'FULL' if full else 'LITE'}) from {dockerfile} ... this may take a while")
    subprocess.run(
        ["docker", "build", "--build-arg", f"FULL={'1' if full else '0'}", "-t", IMAGE, str(ROOT)],
        check=True,
    )
    subprocess.run(["docker", "image", "prune", "-f"], capture_output=True)
    subprocess.run(["docker", "builder", "prune", "-f"], capture_output=True)
    p = subprocess.run(["docker", "image", "inspect", "-f", "{{.Size}}", IMAGE], capture_output=True, text=True)
    try:
        print(f"[+] Image ready. Size: {int(p.stdout.strip()) / 2**30:.1f} GB")
    except ValueError:
        print("[+] Image ready.")


