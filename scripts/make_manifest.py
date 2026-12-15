#!/usr/bin/env python3
"""Gera update.json a partir de um GabrielBoost.exe compilado.

Uso: python scripts/make_manifest.py dist/GabrielBoost.exe 0.4.0 https://.../GabrielBoost.exe
"""
import hashlib, json, sys
from pathlib import Path

exe, version, url = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
sha = hashlib.sha256(exe.read_bytes()).hexdigest()
Path("update.json").write_text(json.dumps(
    {"version": version, "url": url, "sha256": sha,
     "notes": f"GabrielBoost {version}"}, indent=2), encoding="utf-8")
print("update.json gerado:", version, sha)
