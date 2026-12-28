#!/usr/bin/env python3
"""CTF AI Solver v2 entrypoint.

Implementation lives in the `ctf_solver` package. This file re-exports the
public API for backward compatibility with existing commands and imports.
"""
from __future__ import annotations

from ctf_solver.config import *  # noqa: F401,F403
from ctf_solver.utils import clip, ere_escape, need, web_lookup  # noqa: F401
from ctf_solver.flags import Flags  # noqa: F401
from ctf_solver.llm import (  # noqa: F401
    COOLDOWN, USAGE, chat, cloudflare_next_model, openrouter_next_model, provider_ready,
)
from ctf_solver.sandbox import (  # noqa: F401
    Box, auto_install_for, build_image, ctf_volumes, docker_ready,
    extract_missing, host_free_gb, image_exists, purge_volumes,
)
from ctf_solver.recon import (  # noqa: F401
    PLAYBOOK, RECON, detect, recon_archive, recon_binary, recon_common,
    recon_disk, recon_flag_greps, recon_image, recon_memory, recon_other,
    recon_pcap, recon_pwn, recon_web,
)
from ctf_solver.agents import (  # noqa: F401
    LABEL, TEAM_ORDER, WORKERS, Room, huddle, manager_decide, norm_agent,
    parse_reply, solve, system_for,
)
from ctf_solver.cli import main  # noqa: F401

if __name__ == "__main__":
    main()
