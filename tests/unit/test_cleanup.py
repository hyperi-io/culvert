#  Project:      culvert
#  File:         test_cleanup.py
#  Purpose:      Test tests/cleanup.py reaches every stack the docker tiers start
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Run tests/cleanup.py against a docker that only records what it was asked."""

import os
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]


def test_every_test_stack_is_taken_down_with_its_volumes(tmp_path):
    asked = tmp_path / "asked"
    docker = tmp_path / "docker"
    docker.write_text(f'#!/bin/sh\necho "$@" >> {asked}\n', encoding="utf-8")
    docker.chmod(0o755)
    path = f"{tmp_path}{os.pathsep}{os.environ['PATH']}"

    subprocess.run(
        [sys.executable, str(TESTS / "cleanup.py"), "docker"],
        env={**os.environ, "PATH": path},
        check=True,
        timeout=60,
    )

    commands = asked.read_text(encoding="utf-8").splitlines()
    downs = [line for line in commands if " down -v" in line]
    stacks = sorted(TESTS.glob("*/docker-compose*.yml"))
    assert stacks
    for stack in stacks:
        assert any(f"-f {stack} " in line for line in downs), stack.name
