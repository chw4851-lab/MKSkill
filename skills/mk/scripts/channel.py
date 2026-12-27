"""Stable channel only. No credentials, user paths or custom endpoints."""
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.request
import zipfile

from mk_tx import digest, encode, lock, read, require, safe, write

PRODUCT = "MK"
REPOSITORY = f"{PRODUCT}Skill"
BASE = f"https://github.com/chw4851-lab/{REPOSITORY}/releases/download/"
# Filled only by an independently approved trust bootstrap, never from UPDATE.json.
SIGNERS = b""
MAX = 16 * 1024**2


def version(value):
    require(re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", value), "invalid version")
    return tuple(map(int, value.split(".")))


def get(asset, limit=65536):
    with urllib.request.urlopen(BASE + asset, timeout=3) as response:
        host = urllib.request.urlparse(response.url).hostname
        require(response.url.startswith("https://") and host in (
            "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"), host)
        raw = response.read(limit + 1)
        require(len(raw) <= limit, "oversize download")
        return raw


def verify(raw, signature):
    require(SIGNERS, "stable signing identity not provisioned")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "trusted").write_bytes(SIGNERS)
        (root / "signature").write_bytes(signature)
        keygen = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe" if os.name == "nt" else "ssh-keygen"
        proc = subprocess.run([str(keygen), "-Y", "verify", "-f", str(root / "trusted"),
                               "-I", PRODUCT.lower(), "-n", "mk-release", "-s", str(root / "signature")],
                              input=raw, capture_output=True, timeout=5)
        require(proc.returncode == 0, "invalid release signature")
    index = json.loads(raw)
    require(index["product"] == PRODUCT and index["channel"] == "stable"
            and index["tag"] == "v" + index["version"] and index["published"]
            and re.fullmatch("[0-9a-f]{64}", index["sha256"]), "invalid stable index")
    version(index["version"])
    return index


def latest():
    require(SIGNERS, "stable signing identity not provisioned")
    return verify(get("stable/UPDATE.json"), get("stable/UPDATE.json.sig"))


def unpack(raw, pin, index=None):
    require(pin and len(raw) <= MAX and digest(raw) == pin, "package digest mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        require(sum(i.file_size for i in z.infolist()) <= MAX
                and len(names) == len(set(n.casefold() for n in names)), "oversize or duplicate")
        manifest = json.loads(z.read("skills-manifest.json"))
        files = manifest["files"]
        require(set(names) == {"skills-manifest.json"} | {"skills/" + p for p in files}, "unexpected files")
        data = {}
        for rel, expected in files.items():
            require(re.fullmatch(r"[a-z0-9-]+/(?:SKILL\.md|(?:assets|references|scripts)/.+)", rel),
                    "invalid skill path")
            require(not any(n.startswith(".") or n.endswith((" ", ".")) or "\\" in n or ":" in n
                            or not n for n in rel.split("/")), rel)
            data[rel] = z.read("skills/" + rel)
            require(digest(data[rel]) == expected, rel)
    info = json.loads(data["mk/assets/release.json"])
    require(manifest["owner"] == REPOSITORY.lower() and manifest["schema_version"] == 1
            and manifest["package_version"] == info["version"] and info["product"] == PRODUCT
            and sorted({p.split("/")[0] for p in data}) == info["managed_skills"] == manifest["managed_skills"]
            and all(n + "/SKILL.md" in files for n in info["managed_skills"]), "invalid manifest")
    if index:
        require({**index, "managed_skills": info["managed_skills"]} == {**info, "sha256": pin}, "index mismatch")
    else:
        require(info["channel"] == "candidate", "only local candidates may use a manual pin")
    version(info["version"])
    require(info["tag"] == "v" + info["version"] and info["template_version"] in info["compatible"],
            "invalid release")
    require(info["min_updater"] <= 1, "manual bootstrap required")
    return info, data


def check(state, local, auto):
    def lookup():
        index = latest()
        newer = version(index["version"]) > version(local["version"])
        return dict(version=index["version"], newer=newer,
                    manual=index["min_updater"] > 1 or version(index["version"])[0] != version(local["version"])[0],
                    benefits=index["benefits"][:3] if newer else [])

    if not auto:
        return lookup()
    prefs = json.loads(read(safe(state, "preferences.json")) or b"{}")
    now = time.time()
    if not prefs.get("auto", True) or prefs.get("later", 0) > now:
        return {}
    with lock(safe(state, "transactions/check.lock")):
        cache = safe(state, "update-cache.json")
        old = json.loads(read(cache) or b"{}")
        if now - old.get("attempt", 0) < 86400:
            return {}
        write(cache, encode(dict(attempt=now)))
        result = lookup()
        write(cache, encode(dict(attempt=now, result=result)))
        if result["newer"] and prefs.get("skip") != result["version"]:
            return result
        return {}
