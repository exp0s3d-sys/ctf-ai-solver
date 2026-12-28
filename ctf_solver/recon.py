from __future__ import annotations

import os
import re
from pathlib import Path

from .sandbox import Box
from .utils import need

# --------------------------------------------------------------------------- type detection

PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
DISK_EXT = {".img", ".dd", ".iso", ".e01", ".qcow2", ".vmdk", ".vdi", ".vhd", ".vhdx", ".001"}
MEM_EXT = {".mem", ".vmem", ".dmp", ".lime", ".vmss", ".vmsn", ".core"}


def detect(target: Path, fo: str) -> str:
    f = fo.lower()
    ext = target.suffix.lower()
    n = target.name.lower()
    try:
        head = target.open("rb").read(16)
    except OSError:
        head = b""
    size = target.stat().st_size
    if head[:4] in PCAP_MAGICS or "pcap" in f:
        return "pcap"
    if "core file" in f:
        return "memory"
    if head[:4] == b"\x7fELF" or head[:2] == b"MZ" or any(k in f for k in ("elf ", "pe32", "mach-o", "ms-dos executable")):
        return "binary"
    if ext in DISK_EXT or any(k in f for k in ("boot sector", "filesystem", "ext2", "ext3", "ext4", "ntfs",
                                                "fat (", "qcow", "vmware", "virtualbox", "partition", "luks")):
        return "disk"
    if ext in MEM_EXT or (f.strip() == "data" and (ext == ".raw" or any(k in n for k in ("mem", "ram", "dump")) or size > 64 * 2**20)):
        return "memory"
    if any(k in f for k in ("zip archive", "gzip", "tar archive", "7-zip", "rar archive", "xz compressed", "bzip2", "cpio")):
        return "archive"
    if any(k in f for k in ("png image", "jpeg image", "gif image", "bitmap", "image data", "tiff", "webp", "audio", "riff")):
        return "image"
    return "other"


# --------------------------------------------------------------------------- recon pipelines

STAGE_COPY = os.getenv("CTF_STAGE_COPY", "1") == "1"


def recon_common(box: Box):
    try:
        size = box.target.stat().st_size
    except OSError:
        size = 0
    # Reading a file through a Windows bind mount can be slow. Copy it to a Docker volume once to speed up later reads.
    if STAGE_COPY and size >= 50 * 2**20 and not box.low_disk and host_free_gb() > size / 2**30 + 2:
        print(f"    [+] STAGING: copying file ({size / 2**20:.0f} MB) to Docker volume (speeds up later reads)")
        out = box.run('cp "$T" /out/target.bin && ls -l /out/target.bin', 900, label="stage")
        if "target.bin" in out and "cannot" not in out and "No such" not in out:
            box.t = "/out/target.bin"
        else:
            print("    [!] Staging failed; continuing with the original mount.")
    box.step("FILE", 'file "$T"; ls -l "$T"', 60)
    box.file_out = box.evidence[-1][1]
    if size <= 200 * 2**20:
        box.step("HASHES", 'sha256sum "$T"; md5sum "$T"', 120)
    else:
        box.evidence.append(("HASHES", "(skipped: file > 200 MB; hashes are not useful for solving)"))


def recon_flag_greps(box: Box):
    box.step("FLAG GREP raw (ascii + utf16)",
             'strings -a -n 6 "$T" | grep -aEi "$FRE" | head -30; strings -a -el -n 6 "$T" | grep -aEi "$FRE" | head -30', 300)
    box.step("FLAG GREP extracted files in $OUT", 'grep -raEi "$FRE" "$OUT" 2>/dev/null | head -40', 300)


def recon_pcap(box: Box):
    T = 'tshark -r "$T"'
    box.step("CAPINFOS", need("capinfos", 'capinfos "$T" 2>&1 | head -30'))
    box.step("PROTOCOL HIERARCHY", need("tshark", f'{T} -q -z io,phs 2>&1 | head -60'))
    box.step("TCP CONVERSATIONS", need("tshark", f'{T} -q -z conv,tcp 2>&1 | head -40'))
    box.step("UDP CONVERSATIONS", need("tshark", f'{T} -q -z conv,udp 2>&1 | head -30'))
    box.step("HTTP REQUESTS", need("tshark",
             f'{T} -Y http.request -T fields -e frame.number -e ip.src -e http.host -e http.request.method -e http.request.uri 2>&1 | head -80'))
    box.step("EXPORT OBJECTS (http,smb,imf,tftp,dicom)", need("tshark",
             'for p in http smb imf tftp dicom; do mkdir -p "$OUT/obj_$p"; tshark -r "$T" --export-objects $p,"$OUT/obj_$p" >/dev/null 2>&1; done; '
             'find "$OUT" -path "*/obj_*" -type f | head -60'), 300)
    box.step("CREDENTIALS / CLEARTEXT", need("tshark",
             f"{T} -Y 'ftp.request.command==\"USER\" || ftp.request.command==\"PASS\" || http.authorization || pop.request.command || imap.request || smtp.req.command' "
             "-T fields -e frame.number -e ftp.request.command -e ftp.request.arg -e http.authorization 2>/dev/null | head -50"))
    box.step("DNS QUERIES", need("tshark",
             f'{T} -Y dns.qry.name -T fields -e dns.qry.name 2>/dev/null | sort | uniq -c | sort -rn | head -40'))
    box.step("ICMP / USB payloads", need("tshark",
             f'{T} -Y icmp -T fields -e data.data 2>/dev/null | head -15; echo ---USB---; {T} -Y usb.capdata -T fields -e usb.capdata 2>/dev/null | head -15'))
    box.step("FOLLOW FIRST TCP STREAMS (preview)", need("tshark",
             'for i in 0 1 2 3 4 5 6 7; do echo "--- tcp stream $i ---"; tshark -r "$T" -q -z follow,tcp,ascii,$i 2>/dev/null | head -c 2000; done'), 300)
    # KEY STEP: tcpflow reassembles EVERY TCP flow (not just the first 8) into separate files in $OUT.
    # A flag split across TCP segments never shows up contiguously in a raw `strings` dump of the pcap -
    # this is what makes recon_flag_greps() below (which greps $OUT) actually find it.
    box.step("TCPFLOW (reassemble ALL streams -> $OUT/tcpflow)", need("tcpflow",
             'mkdir -p "$OUT/tcpflow" && cd "$OUT/tcpflow" && tcpflow -r "$T" 2>&1 | tail -5; '
             'echo "files: $(find "$OUT/tcpflow" -type f | wc -l)"'), 300)
    box.step("UDP PAYLOADS (raw bytes -> $OUT/udp_payloads.txt)", need("tshark",
             f'{T} -Y udp.payload -T fields -e udp.payload 2>/dev/null | head -c 20000 > "$OUT/udp_payloads.txt"; wc -l "$OUT/udp_payloads.txt"'))
    box.step("STRINGS (head)", 'strings -a -n 8 "$T" | head -120')
    recon_flag_greps(box)
    # Grep again, this time through the reassembled flows AND stream-decoded UDP payloads specifically
    # (recon_flag_greps() only covers $T raw + $OUT at the time it ran; tcpflow output landed in $OUT right before it, so this is the net it was cast for).
    box.step("FLAG GREP on reassembled flows", 'grep -raEi "$FRE" "$OUT/tcpflow" "$OUT/udp_payloads.txt" 2>/dev/null | head -40')


def recon_disk(box: Box):
    fo = box.file_out
    if re.search(r"QCOW|VMware|VirtualBox|VHD", fo, re.I) and not box.low_disk:
        box.step("CONVERT TO RAW", need("qemu-img", 'qemu-img convert -O raw "$T" "$OUT/disk.raw" && ls -l "$OUT/disk.raw"'), 900)
        box.t = "/out/disk.raw"
    mm = box.step("PARTITIONS (mmls)", 'mmls "$T" 2>&1 | head -60')
    parts = []
    for line in mm.splitlines():
        m = re.match(r"\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)", line)
        if not m:
            continue
        idx, _slot, start, _end, _len, desc = m.groups()
        d = desc.lower()
        if any(k in d for k in ("unallocated", "table", "meta", "safety", "extended")):
            continue
        parts.append((int(idx), int(start), d))
    if not parts:
        parts = [(0, 0, "whole-image filesystem")]
    for idx, start, desc in parts[:8]:
        if "swap" in desc:
            box.step(f"SWAP p{idx} strings", f'dd if="$T" bs=512 skip={start} 2>/dev/null | strings -a -n 8 | head -80', 300)
            continue
        fs = box.step(f"FSSTAT p{idx} @sector {start}", f'fsstat -o {start} "$T" 2>&1 | head -25')
        if re.search(r"cannot determine|unsupported|invalid magic", fs, re.I):
            continue
        box.step(f"FILE LISTING p{idx}", f'fls -r -p -o {start} "$T" 2>&1 | head -400')
        box.step(f"DELETED FILES p{idx}", f'fls -rd -p -o {start} "$T" 2>&1 | head -150')
        if box.low_disk:
            print(f"    [!] RECOVER p{idx} skipped (low disk)")
            box.evidence.append((f"RECOVER p{idx} SKIPPED", "Host disk space is low: full recovery skipped. Extract single files with "
                                 f'fls -r -p -o {start} "$T" then icat -o {start} "$T" INODE > "$OUT/file"'))
        else:
            box.step(f"RECOVER p{idx} -> $OUT/recovered/p{idx}",
                     f'mkdir -p "$OUT/recovered/p{idx}" && tsk_recover -e -o {start} "$T" "$OUT/recovered/p{idx}" 2>&1 | tail -5; '
                     f'echo files: $(find "$OUT/recovered/p{idx}" -type f | wc -l)', 900)
        box.step(f"UNALLOCATED SPACE p{idx} flag grep",
                 f'blkls -o {start} "$T" 2>/dev/null | strings -a -n 6 | grep -aEi "$FRE" | head -20', 300)
    box.step("INITRAMFS UNPACK",
             'for f in "$OUT"/recovered/*/initramfs* "$OUT"/recovered/*/boot/initramfs*; do [ -f "$f" ] || continue; '
             'mkdir -p "$OUT/initrd"; (cd "$OUT/initrd" && (zcat "$f" 2>/dev/null || cat "$f") | cpio -idm 2>/dev/null); done; '
             'ls "$OUT/initrd" 2>/dev/null | head -30')
    box.step("INTERESTING PATHS (root/home/opt/srv/tmp/usr/local)",
             "find \"$OUT/recovered\" -type f \\( -path '*/root/*' -o -path '*/home/*' -o -path '*/opt/*' -o -path '*/srv/*' "
             "-o -path '*/tmp/*' -o -path '*/usr/local/*' -o -path '*/var/tmp/*' -o -name '*.txt' -o -name '*flag*' "
             "-o -name '*.png' -o -name '*.zip' -o -name '*history*' \\) 2>/dev/null | head -150")
    recon_flag_greps(box)


def recon_memory(box: Box):
    V = 'V=$(command -v vol || command -v vol.py || command -v volatility3 || echo vol); '
    info = box.step("VOL windows.info (network ON, downloads symbols once)",
                    V + '$V -f "$T" windows.info 2>&1 | head -40', 600, net=True)
    ban = box.step("VOL banners", V + '$V -f "$T" banners.Banners 2>&1 | head -10', 300)
    if re.search(r"NTBuildLab|Kernel Base|Is64Bit", info):
        plugins = [
            ("PSLIST", "windows.pslist.PsList", "head -70"),
            ("PSTREE", "windows.pstree.PsTree", "head -70"),
            ("CMDLINE", "windows.cmdline.CmdLine", "head -70"),
            ("NETSCAN", "windows.netscan.NetScan", "head -60"),
            ("CONSOLES", "windows.cmdscan.CmdScan", "head -40"),
            ("ENVARS (head)", "windows.envars.Envars", "head -60"),
            ("HASHDUMP", "windows.hashdump.Hashdump", "head -20"),
            ("FILESCAN (interesting)", "windows.filescan.FileScan",
             "grep -aEi 'Desktop|Documents|Downloads|flag|secret|pass|\\.zip|\\.txt|\\.png|\\.kdbx|\\.7z|\\.pdf|\\.docx|\\.rar' | head -80"),
            # Advanced/anti-forensics: code injection, hidden/unlinked DLLs, registry artifacts - this is where a "real case"
            # (malware on the box, a rootkit, a hidden credential in the registry) actually gets found, not in pslist/cmdline.
            ("MALFIND (injected/hidden executable memory - classic malware/rootkit indicator)",
             "windows.malfind.Malfind", "head -100"),
            ("LDRMODULES (DLLs hidden from normal listings)", "windows.ldrmodules.LdrModules",
             "grep -aEi 'False' | head -60"),
            ("REGISTRY HIVELIST", "windows.registry.hivelist.HiveList", "head -30"),
        ]
        for title, plug, tail in plugins:
            box.step("VOL " + title, V + f'$V -f "$T" {plug} 2>&1 | {tail}', 600)
    elif re.search(r"Linux version", ban):
        box.step("VOL linux.bash", V + '$V -f "$T" linux.bash 2>&1 | head -60', 600)
        box.step("VOL linux.pslist", V + '$V -f "$T" linux.pslist 2>&1 | head -60', 600)
    recon_flag_greps(box)


def recon_binary(box: Box):
    fo = box.file_out.lower()
    box.step("CHECKSEC", need("pwn", 'pwn checksec "$T" 2>&1 | head -20'))
    box.step("HEADERS", need("readelf", 'readelf -h -l "$T" 2>&1 | head -80') if "elf" in fo else 'echo "not ELF"')
    box.step("SYMBOLS", 'nm -D "$T" 2>&1 | head -60; echo ---; nm "$T" 2>&1 | head -60')
    box.step("STRINGS (head)", 'strings -a -n 6 "$T" | head -250')
    box.step("RABIN2 INFO/IMPORTS", need("rabin2", 'rabin2 -I "$T" 2>&1 | head -40; rabin2 -i "$T" 2>&1 | head -60'))
    box.step("R2 FUNCTIONS", need("r2", 'r2 -q -e scr.color=0 -c "aaa; afl" "$T" 2>&1 | head -120'), 300)
    box.step("R2 DISASM main", need("r2", 'r2 -q -e scr.color=0 -c "aaa; pdf @ main; pdf @ entry0" "$T" 2>&1 | head -220'), 300)
    if "elf" in fo and "core file" not in fo:
        box.step("DYNAMIC RUN (no network, 5s, empty stdin)",
                 'cp "$T" /tmp/target.bin && chmod +x /tmp/target.bin && (timeout 5 /tmp/target.bin </dev/null 2>&1 | head -30); '
                 'echo ---ltrace---; (timeout 8 ltrace -s 200 /tmp/target.bin </dev/null 2>&1 | head -50)', 60)
    recon_flag_greps(box)


def recon_archive(box: Box):
    box.step("LIST", need("7z", '7z l "$T" 2>&1 | head -60'))
    box.step("EXTRACT -> $OUT/x",
             'mkdir -p "$OUT/x" && cd "$OUT/x" && (7z x -y -p"" "$T" 2>&1 | tail -5 || unzip -o "$T" 2>&1 | tail -5 || tar xf "$T" 2>&1); '
             'find "$OUT/x" -type f | head -100', 300)
    box.step("EXTRACTED FILE TYPES", 'find "$OUT/x" -type f | head -40 | while read f; do file "$f"; done')
    recon_flag_greps(box)


def recon_image(box: Box):
    box.step("EXIF", need("exiftool", 'exiftool "$T" 2>&1 | head -60'))
    box.step("PNGCHECK", need("pngcheck", 'pngcheck -v "$T" 2>&1 | head -40'))
    box.step("BINWALK", need("binwalk", 'binwalk -e -C "$OUT/binwalk" "$T" 2>&1 | head -40'), 300)
    box.step("STEGHIDE (empty pass)", need("steghide", 'steghide extract -sf "$T" -p "" -xf "$OUT/steg.out" -f 2>&1 | head -5'))
    box.step("ZSTEG", need("zsteg", 'zsteg -a "$T" 2>&1 | head -60'), 300)
    box.step("STRINGS (head)", 'strings -a -n 8 "$T" | head -100')
    recon_flag_greps(box)


def recon_other(box: Box):
    box.step("STRINGS (head)", 'strings -a -n 6 "$T" | head -150')
    box.step("HEXDUMP (head)", 'xxd "$T" | head -40')
    box.step("BINWALK", need("binwalk", 'binwalk "$T" 2>&1 | head -40'), 300)
    recon_flag_greps(box)


def recon_web(box: Box):
    box.step("HEADERS", 'curl -sI --max-time 15 "$T" 2>&1 | head -40')
    box.step("BODY (head)", 'curl -s --max-time 15 "$T" 2>&1 | head -c 4000')
    box.step("ROBOTS / SITEMAP", 'for p in robots.txt sitemap.xml; do echo "--- $p ---"; curl -s --max-time 10 "$T/$p" 2>&1 | head -c 1500; done')
    box.step("COMMON PATHS", 'for p in admin login api .git/HEAD .env backup.zip .well-known/security.txt readme.md CHANGELOG '
             'wp-login.php wp-json server-status phpinfo.php composer.json composer.lock package.json .htaccess '
             'actuator/health swagger.json swagger-ui.html; '
             'do c=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 "$T/$p"); [ "$c" != "404" ] && echo "$p -> $c"; done')
    box.step("COOKIES", r'curl -s -D - --max-time 10 "$T" -o /dev/null 2>&1 | grep -i "set-cookie\|x-powered-by\|server:"')
    # VERSION FINGERPRINT: this is the step that turns "generic web pentest" into "find the CVE for this exact build" -
    # most real-world/CTF web boxes run ONE specific vulnerable component, and the version string is the key to searchsploit/nmap --script vuln.
    box.step("VERSION FINGERPRINT (generator tags, changelog/version files, JS libs)",
             'curl -s --max-time 10 "$T" 2>&1 | grep -ioE \'<meta[^>]*generator[^>]*>|wordpress [0-9.]+|wp-content|joomla! [0-9.]+|'
             r'drupal [0-9.]+|jquery[.-][0-9][0-9.]*|bootstrap[.-][0-9][0-9.]*|laravel|django|flask|express|apache/[0-9.]+|'
             r'nginx/[0-9.]+|php/[0-9.]+' "' | sort -u | head -30; "
             'for p in CHANGELOG.txt README.md version.txt VERSION .git/HEAD package.json composer.json; '
             'do out=$(curl -s --max-time 8 "$T/$p" 2>&1 | head -c 300); [ -n "$out" ] && echo "--- $p ---" && echo "$out"; done')
    box.step("WHATWEB (if installed)", need("whatweb", 'whatweb -a 3 "$T" 2>&1 | head -40'))
    box.step("NIKTO (known-vuln web scanner)", need("nikto", 'nikto -h "$T" -Tuning x -maxtime 90 2>&1 | head -80'), 150)
    box.step("NMAP -sV --script vuln (service + CVE scan on the host)", need("nmap",
             'H=$(echo "$T" | sed -E "s#^[a-zA-Z]+://##; s#/.*##; s#:.*##"); '
             'P=$(echo "$T" | sed -E "s#^[a-zA-Z]+://[^:/]+:?##; s#/.*##"); P=${P:-80}; '
             'nmap -Pn -sV --script vuln -p "$P" "$H" 2>&1 | head -120'), 200)
    recon_flag_greps(box)


def recon_pwn(box: Box):
    if box.target is not None:
        recon_binary(box)   # checksec/r2/strings/ltrace etc. (already ends with recon_flag_greps)
    if box.url:
        box.step("REMOTE CHECK ($HOST:$PORT)",
                 'echo "REMOTE=$REMOTE HOST=$HOST PORT=$PORT"; '
                 '(exec 3<>/dev/tcp/$HOST/$PORT; timeout 4 cat <&3 | head -c 800) 2>&1 '
                 '|| echo "[could not read a banner directly - normal for many services, use pwntools remote() instead]"')
    if box.target is None:
        recon_flag_greps(box)


RECON = {"pcap": recon_pcap, "disk": recon_disk, "memory": recon_memory, "binary": recon_binary,
         "archive": recon_archive, "image": recon_image, "other": recon_other, "web": recon_web, "pwn": recon_pwn}

PLAYBOOK = {
    "disk": """Files are recovered under $OUT/recovered/pN (tsk_recover). Hunt: /root, /home/*, .bash_history/.ash_history (Alpine uses ash), .git repos (git log --all, git reflog, git fsck --lost-found, git stash list, git checkout <commit> / git restore), hidden dotfiles,
If the challenge description or evidence names a specific GitHub org/repo, you may `git clone --depth 1 <url> "$OUT/repo"` to inspect it (use -c http.extraHeader="Authorization: Bearer $GITHUB_TOKEN" if GITHUB_TOKEN is set, for a higher rate limit). Only the repo named by the challenge - never search GitHub broadly for unrelated secrets.
cron, /etc/shadow (-> john), odd binaries in /usr/local/bin /opt /srv /tmp, sqlite DBs, deleted files (fls -rd; icat -o OFFSET "$T" INODE),
unallocated space (blkls -o OFF "$T" | strings), swap, images (exiftool, binwalk -e, zsteg, steghide), custom binaries (-> reverse with r2/strings/ltrace),
encoded blobs (base64/hex/rot13/xor), timeline (fls -m / mactime). You CANNOT mount/losetup: use TSK, 7z, tsk_recover, icat.
ADVANCED/real-case techniques: `bulk_extractor -o $OUT/be "$T"` carves emails, URLs, crypto keys, credit-card numbers and other structured
artifacts straight out of the raw image/unallocated space, independent of the filesystem - often finds things fls/tsk_recover miss entirely.
`yara -r <rules> $OUT/recovered` (INSTALL a ruleset or write 2-3 simple string/hex rules yourself) flags known-malware or known-string
patterns across every recovered file at once. Anti-forensics: a timestomped file's $FN (filename) timestamps differ from its $SI (standard
info) timestamps in a timeline - `fls -m "/" -o OFFSET "$T" | mactime -b -` surfaces this; also check for suspiciously "clean" (recently
touched) system binaries vs an otherwise old system. Full-disk encryption containers (LUKS, VeraCrypt, BitLocker) show up as high-entropy,
header-less data in `file`/`binwalk` - note it and try a password from elsewhere in the case (notes, memory dump, challenge description)
rather than brute-forcing blindly.""",
    "pcap": """Follow streams (tshark -q -z follow,tcp,ascii,N), reassemble file transfers (http/ftp-data/smb exports in $OUT/obj_*),
credentials, DNS exfiltration (subdomains base32/base64/hex), ICMP payloads, USB HID keystrokes (usb.capdata -> keycodes), TLS (look for keylog),
WiFi handshake (aircrack-ng), covert channels (TTL / ports / IP id), scapy for custom parsing, extracted files -> file/strings/binwalk.""",
    "memory": """Volatility3 = `vol -f "$T" <plugin>` (symbols already cached). Windows: pslist, pstree, cmdline, netscan, filescan, dumpfiles
(--physaddr/--virtaddr, -o $OUT/dump), memmap --pid N --dump, hashdump (-> john), envars, registry.hivelist/printkey, malfind.
Look at notepad/cmd/browser/mspaint/7z/keepass processes, clipboard, console history. Fallback: strings -a / strings -el piped to grep.
Linux dumps need ISF symbols (may be unavailable): fall back to strings, bash history carving, grep.
ADVANCED/real-case: malfind/ldrmodules results (already in recon above) are where injected shellcode, process-hollowing or a hidden/
unlinked malicious DLL actually shows up - a "real case" memory challenge is usually about finding THAT, not just listing processes.
`vol -f "$T" windows.dumpfiles.DumpFiles --virtaddr <addr>` or `--pid <pid> --dump` extracts a flagged region/file for further analysis
(strings, file, or hand it to Reversing). `vol -f "$T" windows.registry.printkey.PrintKey --key <path>` reads specific registry keys
(run keys, UserAssist, recently-used lists) once hivelist gives you a hive offset - this is where persistence/credentials usually hide.
Yara-scan a memory dump for known malware families if a sample/family name is implied by the challenge: `vol -f "$T" yarascan.YaraScan
--yara-string "<pattern>"`.""",
    "binary": """Find the input check: strcmp/memcmp/xor loops/lookup tables. Use r2 (aaa; pdf @ sym; izz; axt), objdump -d, ltrace/strace (works because
binary runs inside the sandbox), gdb -batch. Recreate the algorithm in python (pwntools, z3-solver, pycryptodome available).
Check for packers (UPX: upx -d if available), embedded payloads (binwalk), .NET/Java/Python bytecode (file says so) .""",
    "archive": """Extracted under $OUT/x. Nested archives: extract recursively. Encrypted zip: fcrackzip / john (zip2john) with /usr/share/wordlists/rockyou.txt.
Check each extracted file's type (file), then apply the matching technique.""",
    "image": """Stego: exiftool, binwalk -e, zsteg -a (PNG/BMP), steghide (try passwords from metadata), LSB with python PIL, appended data after IEND/EOI,
channel/bit-plane analysis, strings. Audio: spectrogram ideas (sox/python) if available.""",
    "other": "Unknown format: file/xxd/strings/binwalk, look for magic bytes, try to carve / decode / decompress.",
    "pwn": """Binary exploitation (pwn). $T is a local binary (if one was given) and/or $HOST/$PORT/$REMOTE point at a live remote
service (if one was given) - use pwntools: `from pwn import *; io = remote(os.environ["HOST"], int(os.environ["PORT"]))` for the real
exploit, `process("$T")` locally first to find the offset/crash before going remote. checksec FIRST (NX, PIE, canary, RELRO) - it decides
the technique: no canary -> simple stack overflow; no PIE -> hardcode addresses; PIE on -> need an info leak first; NX on -> ROP instead of
shellcode. Find the crash/offset with `cyclic`/pwntools pattern tools, build the exploit (ROP via ropper/ROPgadget or pwntools ROP()),
leak libc base via a GOT/format-string leak then ret2libc if no local libc is given, or ret2plt/ret2syscall otherwise. Format-string bugs
give arbitrary read/write via %n/%p. gdb (with SYS_PTRACE enabled) works for live debugging; INSTALL pwntools/ropper/one_gadget/patchelf/
seccomp-tools/gdb-peda as needed - never skip a technique just because a tool is missing. Write the working exploit script to $OUT/exploit.py.
A flag only counts once your exploit script actually printed it from the real target (local test runs don't count as proof).""",
    "web": """This is a LIVE CTF web target (network IS enabled, scoped to this challenge only - never pivot to other hosts/IPs).
$T is the base URL (use it directly: curl "$T/path"). Real CTF web boxes almost always run ONE specific, versioned piece of software
with a KNOWN public vulnerability - treat this like a real engagement, not a generic bug hunt: identify, THEN exploit a known CVE first,
and only fall back to manual bug classes if nothing known fits.

STEP 1 - FINGERPRINT (this already ran in recon: see VERSION FINGERPRINT/WHATWEB/NIKTO/NMAP above, but repeat/dig further yourself if the
target is non-standard): exact server software + version (headers, generator meta tags, changelog/readme/package.json/composer.json,
error pages, JS library versions, default login pages, admin panel branding). Read the NIKTO and NMAP --script vuln output above carefully -
they often name a CVE directly.

STEP 2 - MATCH A KNOWN CVE: once you have "product X version Y", INSTALL and run `searchsploit <product> <version>` (e.g.
`searchsploit wordpress 5.8`, `searchsploit apache 2.4.49`) - it searches exploit-db's offline database and often returns a ready PoC
file path (under /usr/share/exploitdb or similar) you can `cat` and adapt directly with curl/python. Also use RESEARCH: "<product> <version>
CVE exploit" to pull public write-ups/PoCs for that exact version if searchsploit has nothing. A specific CVE/version match is almost
always the intended solution on a real-scenario box - prioritize it over generic payload guessing.

STEP 3 - if no known CVE matches (custom/bespoke app), fall back to manual bug-class testing: SQLi (sqlmap, or manual payloads with
curl), auth bypass / IDOR (change IDs/roles), SSTI (Jinja2/Twig payloads like {{7*7}}), command injection, LFI/RFI (../../../etc/passwd,
php filters, log poisoning), file upload bypass, XSS (only matters if there's an admin bot), JWT tampering (alg=none, weak secret via
hashcat), SSRF, insecure deserialization, GraphQL introspection, exposed .git/.env/backup files (clone/download and read source to find
the exact bug instead of guessing blind).

INSTALL sqlmap/nikto/ffuf/gobuster/whatweb/searchsploit/jq/hydra as needed - never skip a technique just because a tool is missing.
Use curl -s/-i/-d/-X for requests; python3 requests if installed; write exploit scripts into $OUT (cookies, CSRF tokens, multi-step auth,
adapted PoC code) rather than retyping long curl one-liners every turn.""",
}

