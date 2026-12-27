"""Stable channel only. No credentials, user paths or custom endpoints."""
import io
import json
import re
import time
import urllib.request
import urllib.parse
import zipfile

from mk_tx import digest, encode, lock, read, require, safe, write

PRODUCT = "MK"
REPOSITORY = f"{PRODUCT}Skill"
BASE = f"https://github.com/chw4851-lab/{REPOSITORY}/releases/download/"
# Filled only by an independently approved trust bootstrap, never from UPDATE.json.
PUBLIC = bytes.fromhex("2daca7849e8af775c86f0cfbebde45b104cc8d666f9e5cf7437b6012892c6374")
DOMAIN = b"mk-release-v1\x00"
LATEST = BASE.removesuffix("download/") + "latest/download/"
MAX = 16 * 1024**2


def version(value):
    require(re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", value), "invalid version")
    return tuple(map(int, value.split(".")))


def trusted(url):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc in (
        "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"),
        "untrusted download host")


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        trusted(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(asset, limit=65536):
    url = (LATEST if asset in ("UPDATE.json", "UPDATE.json.sig") else BASE) + asset
    trusted(url)
    with urllib.request.build_opener(Redirect).open(url, timeout=4) as response:
        trusted(response.url)
        raw = response.read(limit + 1)
        require(len(raw) <= limit, "oversize download")
        return raw


def verify(raw, signature):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise ValueError("install cryptography in the trusted Python environment")
    require(len(raw) <= 65536 and len(signature) == 64, "invalid metadata size")
    try:
        Ed25519PublicKey.from_public_bytes(PUBLIC).verify(signature, DOMAIN + raw)
    except InvalidSignature:
        raise ValueError("invalid release signature")
    index = json.loads(raw)
    require(index["product"] == PRODUCT and index["channel"] == "stable"
            and index["tag"] == "v" + index["version"] and index["published"]
            and re.fullmatch("[0-9a-f]{64}", index["sha256"]), "invalid stable index")
    version(index["version"])
    return index


def latest():
    return verify(get("UPDATE.json"), get("UPDATE.json.sig", 64))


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
        require(version(index["version"]) >= version(local["version"]), "downgrade denied")
        newer = version(index["version"]) > version(local["version"])
        return dict(installed=local["version"], version=index["version"], newer=newer,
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
