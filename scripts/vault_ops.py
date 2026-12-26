#!/usr/bin/env python3
"""Thin wrapper delegating to the single-source skills/vault-maintain/scripts/vault_ops.py."""
from __future__ import annotations

import runpy
from pathlib import Path

TARGET = Path(__file__).resolve().parent.parent / "skills" / "vault-maintain" / "scripts" / "vault_ops.py"

if __name__ == "__main__":
    runpy.run_path(str(TARGET), run_name="__main__")
