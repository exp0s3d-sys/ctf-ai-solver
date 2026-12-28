import inspect
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ctf_solver_v2 as solver


class TestRequirementsAndDockerfile(unittest.TestCase):
    def test_requirements_txt_is_python_deps(self):
        text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("requests", text)
        self.assertNotIn("FROM ", text)

    def test_dockerfile_is_single_source_of_truth(self):
        dockerfile = ROOT / "Dockerfile"
        self.assertTrue(dockerfile.is_file())
        content = dockerfile.read_text(encoding="utf-8")
        self.assertIn("ARG FULL=0", content)
        self.assertFalse(hasattr(solver, "make_dockerfile"))

    def test_build_image_uses_repo_dockerfile(self):
        with mock.patch("ctf_solver.sandbox.subprocess.run") as mrun:
            mrun.return_value = mock.Mock(returncode=0, stdout="1073741824")
            solver.build_image(full=True)
        first_cmd = mrun.call_args_list[0][0][0]
        self.assertEqual(first_cmd[:2], ["docker", "build"])
        self.assertIn("FULL=1", first_cmd)
        self.assertEqual(first_cmd[-1], str(solver.ROOT))


class TestFlags(unittest.TestCase):
    def test_detects_plain_and_encoded_flags(self):
        flags = solver.Flags("picoCTF{")
        flags.scan("here is picoCTF{hello_world_123}", "test")
        self.assertTrue(flags.known("picoCTF{hello_world_123}"))

    def test_detects_base64_flag(self):
        import base64
        encoded = base64.b64encode(b"picoCTF{b64_secret}").decode()
        flags = solver.Flags("picoCTF{")
        flags.scan(f"blob={encoded}", "test")
        self.assertTrue(flags.known("picoCTF{b64_secret}"))

    def test_detects_hex_flag(self):
        hx = b"picoCTF{hex_secret}".hex()
        flags = solver.Flags("picoCTF{")
        flags.scan(f"blob={hx}", "test")
        self.assertTrue(flags.known("picoCTF{hex_secret}"))

    def test_rejects_flag_echoed_from_agent_command(self):
        flags = solver.Flags("picoCTF{")
        fake = "picoCTF{hallucinated_flag}"
        cmd = f"echo {fake}"
        flags.scan(fake, "agent step1", cmd=cmd)
        self.assertEqual(flags.cands, {})

    def test_allows_flag_not_in_command(self):
        flags = solver.Flags("picoCTF{")
        real = "picoCTF{real_found_flag}"
        flags.scan(real, "agent step1", cmd="cat /out/flag.txt")
        self.assertTrue(flags.known(real))


class TestGithubTokenIsolation(unittest.TestCase):
    def _make_box(self):
        flags = solver.Flags("flag{")
        with mock.patch("ctf_solver.sandbox.subprocess.run") as mrun, \
             mock.patch("ctf_solver.sandbox.atexit.register"):
            mrun.return_value = mock.Mock(returncode=0, stdout="")
            return solver.Box(target=None, flags=flags, url="http://127.0.0.1:8080", fresh=False)

    def test_github_token_not_passed_by_default(self):
        box = self._make_box()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_secret123"}, clear=False), \
             mock.patch("ctf_solver.config.PASS_GITHUB_TOKEN", False):
            args = box._args("c1", "echo hi", 30, False, "strict")
            self.assertFalse(any("ghp_secret123" in a for a in args))
            self.assertFalse(any(a.startswith("GITHUB_TOKEN=") for a in args))

    def test_github_token_passed_when_explicitly_enabled(self):
        box = self._make_box()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_secret123"}, clear=False), \
             mock.patch("ctf_solver.config.PASS_GITHUB_TOKEN", True):
            args = box._args("c1", "echo hi", 30, False, "strict")
            self.assertIn("GITHUB_TOKEN=ghp_secret123", args)


class TestReconWeb(unittest.TestCase):
    def test_version_fingerprint_grep_has_no_stray_backslash(self):
        captured = []

        class DummyBox:
            def step(self, title, cmd, timeout=None, net=False):
                captured.append((title, cmd))
                return ""

        solver.recon_web(DummyBox())
        fp_cmds = [cmd for title, cmd in captured if "VERSION FINGERPRINT" in title]
        self.assertEqual(len(fp_cmds), 1)
        cmd = fp_cmds[0]
        self.assertNotIn(r"php/[0-9.]+\'", cmd)
        self.assertIn("php/[0-9.]+'", cmd)


class TestHuddleStuckSeparation(unittest.TestCase):
    def test_huddle_does_not_reset_stuck_counter(self):
        import re
        src = inspect.getsource(solver.solve)
        self.assertIn("huddle_stuck, last_huddle = 0, step", src)
        self.assertIsNone(re.search(r"\bstuck, last_huddle = 0, step\b", src))


class TestReplyParsingAndHelpers(unittest.TestCase):
    def test_parse_reply_fields(self):
        reply = (
            "THOUGHT: Inspect the binary.\n"
            "NOTE: Found stripped ELF\n"
            "HANDOFF: reversing | Disassemble main()\n"
            "```bash\n"
            "file target\n"
            "```\n"
        )
        parsed = solver.parse_reply(reply)
        self.assertEqual(parsed["thought"], "Inspect the binary.")
        self.assertEqual(parsed["notes"], ["Found stripped ELF"])
        self.assertEqual(parsed["handoff"], ("reversing", "Disassemble main()"))
        self.assertEqual(parsed["cmds"], ["file target"])
        self.assertFalse(parsed["truncated"])

    def test_parse_reply_detects_truncation(self):
        reply = "THOUGHT: Running script\n```bash\necho hi"
        parsed = solver.parse_reply(reply)
        self.assertTrue(parsed["truncated"])

    def test_extract_missing_filters_never_auto(self):
        text = (
            "bash: line 1: zsteg: command not found\n"
            "sh: 1: sudo: command not found\n"
            "ModuleNotFoundError: No module named 'Crypto.Cipher'\n"
        )
        missing = set(solver.extract_missing(text))
        self.assertIn("zsteg", missing)
        self.assertIn("Crypto", missing)
        self.assertNotIn("sudo", missing)


if __name__ == "__main__":
    unittest.main()
