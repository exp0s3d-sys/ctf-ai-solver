from __future__ import annotations

import base64
import codecs
import re

from .utils import ere_escape


class Flags:
    def __init__(self, prefix: str):
        self.prefix = prefix.strip()
        if self.prefix:
            p = self.prefix if self.prefix.endswith("{") else self.prefix + "{"
            self.rx = [re.compile(re.escape(p) + r"[ -~]{1,200}?\}")]
            self.ere = ere_escape(p) + r"[^}]{1,200}\}"
        else:
            self.rx = [
                re.compile(r"(?i)\b[a-z0-9_]{0,12}(?:ctf|flag|htb|thm|csc|csaw)[a-z0-9_]{0,6}\{[ -~]{4,150}?\}"),
                re.compile(r"\b[A-Z][A-Z0-9_]{2,9}\{[ -~]{6,120}?\}"),
            ]
            self.ere = r"(picoctf|flag|htb|thm|ctf|csaw|ductf)[a-z0-9_]{0,10}\{[^}]{4,150}\}"
        self.cands: dict[str, str] = {}

    def _add(self, text: str, how: str, source: str, cmd: str = ""):
        for rx in self.rx:
            for m in rx.finditer(text):
                f = m.group(0)
                if cmd and f in cmd:
                    continue
                if f not in self.cands:
                    self.cands[f] = f"{how} in {source}"
                    print(f"    [FLAG?] {f}   ({how} in: {source})")

    def scan(self, text: str, source: str, cmd: str = ""):
        if not text:
            return
        self._add(text, "plain", source, cmd=cmd)
        try:
            self._add(codecs.decode(text, "rot13"), "rot13", source, cmd=cmd)
        except Exception:
            pass
        self._add(text[::-1], "reversed", source, cmd=cmd)
        toks = list(set(re.findall(r"[A-Za-z0-9+/]{20,4000}={0,2}", text)))[:300]
        for tok in toks:
            try:
                dec = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("latin-1")
            except Exception:
                continue
            self._add(dec, "base64", source, cmd=cmd)
        for tok in list(set(re.findall(r"\b(?:[0-9a-fA-F]{2}){10,2000}\b", text)))[:200]:
            try:
                dec = bytes.fromhex(tok).decode("latin-1")
            except Exception:
                continue
            self._add(dec, "hex", source, cmd=cmd)

    def known(self, claimed: str) -> bool:
        return any(c in claimed or claimed in c for c in self.cands)


