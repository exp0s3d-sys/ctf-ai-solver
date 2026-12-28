# CTF AI Solver

An experimental multi-agent CLI CTF assistant that coordinates AI providers with a Docker-based Kali Linux sandbox across forensics, reverse engineering, cryptography, steganography, and web/pwn reconnaissance.

Four agents collaborate in a shared notebook and chat:
- **Manager**: reviews recon, plans the investigation, routes tasks, and challenges claims
- **Forensics**: analyzes disks, PCAPs, memory dumps, and archives (`sleuthkit`, `tshark`, `volatility3`, etc.)
- **Reversing**: analyzes binaries (`radare2`, `gdb`, `ltrace`, Python)
- **Crypto**: handles encodings, ciphers, steganography, and passwords

## Project structure

```text
ctf_solver_v2.py        # Backward-compatible CLI entrypoint & re-exports
ctf_solver/
  config.py             # Environment loading, paths, provider configs, limits
  utils.py              # Text clipping, escaping, web lookup helpers
  flags.py              # Flag scanner (plain/b64/hex/rot13/reversed + echo guard)
  llm.py                # Multi-provider chat client with fallback & pacing
  sandbox.py            # Docker sandbox lifecycle, profiles, tool auto-install
  recon.py              # File-type detection & automated recon pipelines
  agents.py             # Room, reply parser, manager, huddle, solve loop
  cli.py                # Interactive menus & argparse CLI
tests/
  test_solver.py        # Unit tests (no Docker or API keys required)
benchmarks/
  run_benchmark.py      # 12-challenge offline benchmark runner
Dockerfile              # Single source of truth (--build-arg FULL=0|1)
requirements.txt        # Python dependencies
```

## Requirements

- Python 3.10+
- Docker Desktop (or another Docker Engine)
- At least one API key from a supported provider: Groq, Cloudflare Workers AI, OpenRouter, DeepSeek, OpenAI, or Gemini

## Quick start

1. Install Python dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

2. Copy `.env.example` to `.env` and add your provider credentials. Keep `.env` private; it is ignored by Git.

3. Build the Docker sandbox image once (use `--full` for extra tools like `pwntools`, `capstone`, `zsteg`, and `rockyou.txt`):

   ```powershell
   python ctf_solver_v2.py --build
   # or:
   python ctf_solver_v2.py --build --full
   ```

4. Put challenge files in `shared_workspace/`, then start the interactive menu:

   ```powershell
   python ctf_solver_v2.py
   ```

You can also launch the menu on Windows with `start.bat`. Generated reports are written under `reports/` and checkpoints under `ctf_state/` (both ignored by Git).

## CLI examples

```powershell
python ctf_solver_v2.py --check
python ctf_solver_v2.py --all --flag "picoCTF{"
python ctf_solver_v2.py challenge-file --flag "flag{"
python ctf_solver_v2.py --url http://127.0.0.1:8080 --desc "local practice challenge"
```

File arguments refer to files inside `shared_workspace/`. Only use web/pwn mode against systems you own or are authorized to test.

## Demo

Record a quick terminal demo (for example with [VHS](https://github.com/charmbracelet/vhs) or [asciinema](https://asciinema.org/)) showing:

```text
python ctf_solver_v2.py --check
python ctf_solver_v2.py challenge.bin --flag "picoCTF{"
```

and embed the resulting GIF at `docs/demo.gif`.

## Tests & offline benchmark

No API keys or Docker daemon are required to run unit tests or the offline benchmark:

```powershell
python -m unittest discover -s tests -v
python benchmarks/run_benchmark.py
```

Latest offline benchmark result (`benchmarks/run_benchmark.py`):

- **12/12 (100%)** across plain, Base64, padded Base64, hex, uppercase hex, ROT13, reversed, multi-line noise, auto-prefix detection, echoed fake-flag rejection, and PCAP magic-byte detection.

## Configuration & security

Set one or more provider keys in `.env` or your shell environment. Common optional settings:

- `CTF_PROVIDERS`, `CTF_MANAGER_ORDER`, `CTF_FORENSICS_ORDER`, `CTF_REVERSING_ORDER`, `CTF_CRYPTO_ORDER`
- `GROQ_MODEL`, `OPENROUTER_MODEL`, `GEMINI_MODEL`, `CLOUDFLARE_MODEL`
- `CTF_PREFIX`, `CTF_STEPS`, `CTF_MEM`, `CTF_CMD_TIMEOUT`
- `CTF_HUDDLE_EVERY` (default `3`), `CTF_STUCK_LIMIT` (default `10`) — huddles are tracked separately from the auto-stop counter
- `CTF_PASS_GITHUB_TOKEN` (default `0`) — `GITHUB_TOKEN` is **not** passed into the Docker sandbox unless you explicitly opt in with `CTF_PASS_GITHUB_TOKEN=1`

## License

Released under the [MIT License](LICENSE).
