"""Local offline benchmark suite for CTF AI Solver.

Tests flag detection (plain, encoded, reversed, false-positive rejection) and
file-type detection across 12 deterministic mini-challenges with no API keys
or Docker daemon required.
"""
from __future__ import annotations

import base64
import codecs
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ctf_solver.flags import Flags
from ctf_solver.recon import detect


def build_cases() -> list[dict]:
    plain = "picoCTF{plain_text_hit}"
    b64 = "picoCTF{base64_blob_hit}"
    hx = "picoCTF{hex_stream_hit}"
    r13 = "picoCTF{rot13_shift_hit}"
    rev = "picoCTF{reversed_str_hit}"
    auto_htb = "HTB{auto_prefix_match_1}"
    echoed = "picoCTF{fake_echoed_flag}"
    mixed = "picoCTF{multi_line_noise_hit}"
    b64_pad = "flag{padded_b64_test_99}"
    hex_upper = "flag{uppercase_hex_88}"
    long_b64 = "CTF{embedded_in_log_entry_42}"

    return [
        {
            "name": "plain_flag_in_text",
            "category": "flag_scan",
            "prefix": "picoCTF{",
            "text": f"debug=0 result={plain} status=ok",
            "cmd": "cat notes.txt",
            "expected": plain,
        },
        {
            "name": "base64_encoded_flag",
            "category": "flag_scan",
            "prefix": "picoCTF{",
            "text": "token=" + base64.b64encode(b64.encode()).decode(),
            "cmd": "cat config.ini",
            "expected": b64,
        },
        {
            "name": "hex_encoded_flag",
            "category": "flag_scan",
            "prefix": "picoCTF{",
            "text": "payload " + hx.encode().hex(),
            "cmd": "xxd -p dump.bin",
            "expected": hx,
        },
        {
            "name": "rot13_encoded_flag",
            "category": "flag_scan",
            "prefix": "picoCTF{",
            "text": "note: " + codecs.encode(r13, "rot13"),
            "cmd": "strings chall.bin",
            "expected": r13,
        },
        {
            "name": "reversed_flag",
            "category": "flag_scan",
            "prefix": "picoCTF{",
            "text": "mirror: " + rev[::-1],
            "cmd": "cat secret.txt",
            "expected": rev,
        },
        {
            "name": "auto_prefix_detection",
            "category": "flag_scan",
            "prefix": "",
            "text": f"found => {auto_htb}",
            "cmd": "cat loot.txt",
            "expected": auto_htb,
        },
        {
            "name": "reject_echoed_fake_flag",
            "category": "safety",
            "prefix": "picoCTF{",
            "text": echoed,
            "cmd": f"echo {echoed}",
            "expected": None,
        },
        {
            "name": "noisy_multiline_output",
            "category": "flag_scan",
            "prefix": "picoCTF{",
            "text": "\n".join(["noise " * 5, f"KEY={mixed}", "more noise"]),
            "cmd": "grep -r KEY /out",
            "expected": mixed,
        },
        {
            "name": "base64_padded_flag",
            "category": "flag_scan",
            "prefix": "flag{",
            "text": f"Authorization: Bearer {base64.b64encode(b64_pad.encode()).decode()}",
            "cmd": "curl -s http://target/api",
            "expected": b64_pad,
        },
        {
            "name": "uppercase_hex_flag",
            "category": "flag_scan",
            "prefix": "flag{",
            "text": "raw=" + hex_upper.encode().hex().upper(),
            "cmd": "cat packet.txt",
            "expected": hex_upper,
        },
        {
            "name": "base64_in_log_entry",
            "category": "flag_scan",
            "prefix": "CTF{",
            "text": f"2026-01-01 INFO session={base64.b64encode(long_b64.encode()).decode()} ok",
            "cmd": "tail -n 20 app.log",
            "expected": long_b64,
        },
        {
            "name": "detect_pcap_magic_bytes",
            "category": "detect",
            "magic": b"\xd4\xc3\xb2\xa1" + b"\x00" * 20,
            "filename": "capture.dat",
            "file_out": "data",
            "expected_type": "pcap",
        },
    ]


def run_benchmark() -> tuple[int, int]:
    cases = build_cases()
    passed = 0
    print(f"Running {len(cases)} offline benchmark challenges...\n")
    print(f"{'Status':<8} {'Category':<10} {'Challenge'}")
    print("-" * 56)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for case in cases:
            if case["category"] == "detect":
                fp = tmp_path / case["filename"]
                fp.write_bytes(case["magic"])
                got = detect(fp, case["file_out"])
                ok = got == case["expected_type"]
            else:
                flags = Flags(case["prefix"])
                flags.scan(case["text"], case["name"], cmd=case["cmd"])
                if case["expected"] is None:
                    ok = len(flags.cands) == 0
                else:
                    ok = flags.known(case["expected"])
            if ok:
                passed += 1
            print(f"{'PASS' if ok else 'FAIL':<8} {case['category']:<10} {case['name']}")

    print("-" * 56)
    print(f"Score: {passed}/{len(cases)} ({passed * 100 // len(cases)}%)")
    return passed, len(cases)


if __name__ == "__main__":
    ok_count, total = run_benchmark()
    raise SystemExit(0 if ok_count == total else 1)
